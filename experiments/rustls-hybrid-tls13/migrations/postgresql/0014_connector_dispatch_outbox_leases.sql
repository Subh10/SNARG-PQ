-- Durable connector dispatch outbox with fenced worker leases.
-- The outbox stores metadata and a request digest only; workers must resolve
-- payloads from an approved, separately protected source before any connector I/O.
BEGIN;

CREATE TABLE aegis_authority.connector_dispatch_outbox (
    tenant_id text NOT NULL,
    execution_id text NOT NULL,
    status text NOT NULL DEFAULT 'pending'
      CHECK (status IN ('pending', 'leased', 'completed', 'dead_letter')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts integer NOT NULL DEFAULT 8 CHECK (max_attempts BETWEEN 1 AND 20),
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_owner text CHECK (lease_owner IS NULL OR length(lease_owner) BETWEEN 1 AND 200),
    lease_token uuid,
    lease_generation bigint NOT NULL DEFAULT 0 CHECK (lease_generation >= 0),
    lease_until timestamptz,
    last_error text CHECK (last_error IS NULL OR length(last_error) <= 500),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz,
    PRIMARY KEY (tenant_id, execution_id),
    FOREIGN KEY (tenant_id, execution_id)
      REFERENCES aegis_authority.connector_dispatch_intents (tenant_id, execution_id),
    CHECK (
      (status = 'leased' AND lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
      OR
      (status <> 'leased' AND lease_owner IS NULL AND lease_until IS NULL)
    ),
    CHECK ((status = 'completed') = (completed_at IS NOT NULL))
);

CREATE INDEX connector_dispatch_outbox_ready_idx
 ON aegis_authority.connector_dispatch_outbox (tenant_id, available_at, created_at)
 WHERE status IN ('pending', 'leased');

ALTER TABLE aegis_authority.connector_dispatch_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.connector_dispatch_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON aegis_authority.connector_dispatch_outbox
 USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
 WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

-- Atomically validate durable approval, create/replay the fenced dispatch intent,
-- and ensure exactly one outbox row exists for that intent.
CREATE FUNCTION aegis_authority.enqueue_approved_connector_dispatch(
    p_tenant_id text, p_execution_id text, p_workflow_id text, p_workflow_version text,
    p_step_id text, p_connector_kind text, p_approved_by text,
    p_approval_idempotency_key text, p_idempotency_key text, p_request_digest bytea
)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $enqueue$
DECLARE v_result text;
DECLARE v_existing aegis_authority.connector_dispatch_outbox%ROWTYPE;
DECLARE v_existing_execution_id text;
BEGIN
    IF nullif(current_setting('aegis.tenant_id', true), '') IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'tenant context mismatch';
    END IF;
    v_result := aegis_authority.record_approved_connector_dispatch_intent(
      p_tenant_id, p_execution_id, p_workflow_id, p_workflow_version, p_step_id,
      p_connector_kind, p_approved_by, p_approval_idempotency_key, p_idempotency_key, p_request_digest
    );
    SELECT execution_id INTO v_existing_execution_id
      FROM aegis_authority.connector_dispatch_intents
     WHERE tenant_id=p_tenant_id AND idempotency_key=p_idempotency_key;
    IF v_existing_execution_id IS DISTINCT FROM p_execution_id THEN
      RAISE EXCEPTION 'dispatch idempotency key is bound to a different execution';
    END IF;
    INSERT INTO aegis_authority.connector_dispatch_outbox(tenant_id, execution_id)
      VALUES (p_tenant_id, p_execution_id)
      ON CONFLICT (tenant_id, execution_id) DO NOTHING;
    SELECT * INTO v_existing FROM aegis_authority.connector_dispatch_outbox
      WHERE tenant_id=p_tenant_id AND execution_id=p_execution_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'outbox enqueue failed'; END IF;
    RETURN CASE WHEN v_result = 'created' THEN 'created' ELSE 'replayed' END;
END;
$enqueue$;

-- One worker claim at a time per row. Expired leases may be reclaimed, but every
-- claim increments a fencing generation and rotates the unguessable lease token.
CREATE FUNCTION aegis_authority.claim_connector_dispatch_outbox(
    p_tenant_id text, p_worker_id text, p_lease_seconds integer
)
RETURNS TABLE (
    execution_id text, workflow_id text, workflow_version text, step_id text,
    connector_kind text, request_digest_hex text, lease_token uuid,
    lease_generation bigint, attempt_number integer, lease_until timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $claim$
DECLARE v_row aegis_authority.connector_dispatch_outbox%ROWTYPE;
BEGIN
    IF nullif(current_setting('aegis.tenant_id', true), '') IS DISTINCT FROM p_tenant_id THEN
      RAISE EXCEPTION 'tenant context mismatch';
    END IF;
    IF p_worker_id IS NULL OR length(p_worker_id) NOT BETWEEN 1 AND 200
       OR p_worker_id <> session_user
       OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 5 AND 300
    THEN RAISE EXCEPTION 'worker identity must match authenticated database principal and lease duration must be valid'; END IF;

    UPDATE aegis_authority.connector_dispatch_outbox o
       SET status='dead_letter', lease_owner=NULL, lease_until=NULL,
           last_error=coalesce(o.last_error, 'lease attempts exhausted'),
           updated_at=clock_timestamp()
     WHERE o.tenant_id=p_tenant_id AND o.status IN ('pending','leased')
       AND o.attempts >= o.max_attempts
       AND (o.status='pending' OR o.lease_until <= clock_timestamp());

    SELECT o.* INTO v_row
      FROM aegis_authority.connector_dispatch_outbox o
     WHERE o.tenant_id=p_tenant_id
       AND o.attempts < o.max_attempts
       AND (
         (o.status='pending' AND o.available_at <= clock_timestamp())
         OR (o.status='leased' AND o.lease_until <= clock_timestamp())
       )
     ORDER BY o.available_at, o.created_at
     FOR UPDATE SKIP LOCKED
     LIMIT 1;
    IF NOT FOUND THEN RETURN; END IF;

    UPDATE aegis_authority.connector_dispatch_outbox o
       SET status='leased', attempts=o.attempts + 1,
           lease_owner=p_worker_id, lease_token=gen_random_uuid(),
           lease_generation=o.lease_generation + 1,
           lease_until=clock_timestamp() + make_interval(secs => p_lease_seconds),
           updated_at=clock_timestamp()
     WHERE o.tenant_id=p_tenant_id AND o.execution_id=v_row.execution_id
     RETURNING o.* INTO v_row;

    RETURN QUERY
      SELECT i.execution_id, i.workflow_id, i.workflow_version, i.step_id,
             i.connector_kind, encode(i.request_digest, 'hex'),
             v_row.lease_token, v_row.lease_generation, v_row.attempts, v_row.lease_until
        FROM aegis_authority.connector_dispatch_intents i
       WHERE i.tenant_id=p_tenant_id AND i.execution_id=v_row.execution_id;
END;
$claim$;

CREATE FUNCTION aegis_authority.complete_connector_dispatch_outbox(
    p_tenant_id text, p_execution_id text, p_lease_token uuid, p_lease_generation bigint
)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $complete$
DECLARE v_row aegis_authority.connector_dispatch_outbox%ROWTYPE;
BEGIN
    IF nullif(current_setting('aegis.tenant_id', true), '') IS DISTINCT FROM p_tenant_id THEN
      RAISE EXCEPTION 'tenant context mismatch';
    END IF;
    SELECT * INTO v_row FROM aegis_authority.connector_dispatch_outbox
      WHERE tenant_id=p_tenant_id AND execution_id=p_execution_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'outbox execution not found'; END IF;
    IF v_row.status='completed' AND v_row.lease_token=p_lease_token
       AND v_row.lease_generation=p_lease_generation THEN RETURN 'replayed'; END IF;
    IF v_row.status <> 'leased' OR v_row.lease_token IS DISTINCT FROM p_lease_token
       OR v_row.lease_generation <> p_lease_generation
       OR v_row.lease_until <= clock_timestamp()
    THEN RAISE EXCEPTION 'stale or expired connector dispatch lease'; END IF;

    UPDATE aegis_authority.connector_dispatch_outbox
       SET status='completed', lease_owner=NULL, lease_until=NULL,
           completed_at=clock_timestamp(), updated_at=clock_timestamp()
     WHERE tenant_id=p_tenant_id AND execution_id=p_execution_id;
    RETURN 'completed';
END;
$complete$;

CREATE FUNCTION aegis_authority.retry_connector_dispatch_outbox(
    p_tenant_id text, p_execution_id text, p_lease_token uuid,
    p_lease_generation bigint, p_error text, p_delay_seconds integer
)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $retry$
DECLARE v_row aegis_authority.connector_dispatch_outbox%ROWTYPE;
BEGIN
    IF nullif(current_setting('aegis.tenant_id', true), '') IS DISTINCT FROM p_tenant_id THEN
      RAISE EXCEPTION 'tenant context mismatch';
    END IF;
    IF p_error IS NULL OR length(p_error) NOT BETWEEN 1 AND 500
       OR p_delay_seconds IS NULL OR p_delay_seconds NOT BETWEEN 0 AND 86400
    THEN RAISE EXCEPTION 'invalid retry metadata'; END IF;
    SELECT * INTO v_row FROM aegis_authority.connector_dispatch_outbox
      WHERE tenant_id=p_tenant_id AND execution_id=p_execution_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'outbox execution not found'; END IF;
    IF v_row.status <> 'leased' OR v_row.lease_token IS DISTINCT FROM p_lease_token
       OR v_row.lease_generation <> p_lease_generation
       OR v_row.lease_until <= clock_timestamp()
    THEN RAISE EXCEPTION 'stale or expired connector dispatch lease'; END IF;

    UPDATE aegis_authority.connector_dispatch_outbox
       SET status=CASE WHEN attempts >= max_attempts THEN 'dead_letter' ELSE 'pending' END,
           lease_owner=NULL, lease_until=NULL,
           available_at=clock_timestamp() + make_interval(secs => p_delay_seconds),
           last_error=p_error, updated_at=clock_timestamp()
     WHERE tenant_id=p_tenant_id AND execution_id=p_execution_id;
    RETURN CASE WHEN v_row.attempts >= v_row.max_attempts THEN 'dead_letter' ELSE 'retry_scheduled' END;
END;
$retry$;

REVOKE ALL ON FUNCTION aegis_authority.enqueue_approved_connector_dispatch(text, text, text, text, text, text, text, text, text, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.claim_connector_dispatch_outbox(text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.complete_connector_dispatch_outbox(text, text, uuid, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.retry_connector_dispatch_outbox(text, text, uuid, bigint, text, integer) FROM PUBLIC;

COMMIT;
