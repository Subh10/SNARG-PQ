-- Durable, tenant-scoped connector dispatch idempotency and revocation fence.
-- This persists dispatch metadata only; it does not execute a connector.
BEGIN;

CREATE TABLE aegis_authority.connector_dispatch_intents (
    tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
    execution_id text NOT NULL CHECK (length(execution_id) BETWEEN 1 AND 200),
    workflow_id text NOT NULL CHECK (length(workflow_id) BETWEEN 1 AND 200),
    workflow_version text NOT NULL CHECK (length(workflow_version) BETWEEN 1 AND 80),
    step_id text NOT NULL CHECK (length(step_id) BETWEEN 1 AND 200),
    connector_kind text NOT NULL CHECK (connector_kind IN ('local_evidence_reader', 'advisory_lookup', 'ticket_draft')),
    approved_by text NOT NULL CHECK (length(approved_by) BETWEEN 1 AND 200),
    approval_idempotency_key text NOT NULL CHECK (length(approval_idempotency_key) BETWEEN 1 AND 200),
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, execution_id),
    UNIQUE (tenant_id, idempotency_key)
);

CREATE TABLE aegis_authority.connector_dispatch_revocations (
    tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
    workflow_id text NOT NULL CHECK (length(workflow_id) BETWEEN 1 AND 200),
    workflow_version text NOT NULL CHECK (length(workflow_version) BETWEEN 1 AND 80),
    step_id text NOT NULL CHECK (length(step_id) BETWEEN 1 AND 200),
    revoked_by text NOT NULL CHECK (length(revoked_by) BETWEEN 1 AND 200),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
    revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, workflow_id, workflow_version, step_id),
    UNIQUE (tenant_id, idempotency_key)
);

DO $rls$
DECLARE table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'connector_dispatch_intents', 'connector_dispatch_revocations'
    ]
    LOOP
        EXECUTE format('ALTER TABLE aegis_authority.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE aegis_authority.%I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON aegis_authority.%I
             USING (tenant_id = nullif(current_setting(''aegis.tenant_id'', true), ''''))
             WITH CHECK (tenant_id = nullif(current_setting(''aegis.tenant_id'', true), ''''))',
            table_name
        );
    END LOOP;
END;
$rls$;

-- Revocation and dispatch serialize on the exact tenant/workflow/version/step
-- scope. Whichever transaction obtains the lock first defines the linearization
-- order. A dispatch after a committed revocation is rejected.
CREATE FUNCTION aegis_authority.revoke_connector_dispatch_scope(
    p_tenant_id text,
    p_workflow_id text,
    p_workflow_version text,
    p_step_id text,
    p_revoked_by text,
    p_reason text,
    p_idempotency_key text
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $revoke$
DECLARE v_current_tenant text;
BEGIN
    v_current_tenant := nullif(current_setting('aegis.tenant_id', true), '');
    IF v_current_tenant IS NULL OR v_current_tenant <> p_tenant_id THEN
        RAISE EXCEPTION 'tenant context mismatch';
    END IF;
    IF p_workflow_id IS NULL OR length(p_workflow_id) NOT BETWEEN 1 AND 200
       OR p_workflow_version IS NULL OR length(p_workflow_version) NOT BETWEEN 1 AND 80
       OR p_step_id IS NULL OR length(p_step_id) NOT BETWEEN 1 AND 200
       OR p_revoked_by IS NULL OR length(p_revoked_by) NOT BETWEEN 1 AND 200
       OR p_reason IS NULL OR length(p_reason) NOT BETWEEN 1 AND 500
       OR p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 1 AND 200
    THEN
        RAISE EXCEPTION 'invalid connector dispatch revocation';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(
        p_tenant_id || ':' || p_workflow_id || ':' || p_workflow_version || ':' || p_step_id, 0
    ));
    INSERT INTO aegis_authority.connector_dispatch_revocations (
        tenant_id, workflow_id, workflow_version, step_id,
        revoked_by, reason, idempotency_key
    ) VALUES (
        p_tenant_id, p_workflow_id, p_workflow_version, p_step_id,
        p_revoked_by, p_reason, p_idempotency_key
    ) ON CONFLICT (tenant_id, workflow_id, workflow_version, step_id) DO NOTHING;
END;
$revoke$;

CREATE FUNCTION aegis_authority.record_connector_dispatch_intent(
    p_tenant_id text,
    p_execution_id text,
    p_workflow_id text,
    p_workflow_version text,
    p_step_id text,
    p_connector_kind text,
    p_approved_by text,
    p_approval_idempotency_key text,
    p_idempotency_key text,
    p_request_digest bytea
)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $dispatch$
DECLARE
    v_current_tenant text;
    v_existing aegis_authority.connector_dispatch_intents%ROWTYPE;
BEGIN
    v_current_tenant := nullif(current_setting('aegis.tenant_id', true), '');
    IF v_current_tenant IS NULL OR v_current_tenant <> p_tenant_id THEN
        RAISE EXCEPTION 'tenant context mismatch';
    END IF;
    IF p_execution_id IS NULL OR length(p_execution_id) NOT BETWEEN 1 AND 200
       OR p_workflow_id IS NULL OR length(p_workflow_id) NOT BETWEEN 1 AND 200
       OR p_workflow_version IS NULL OR length(p_workflow_version) NOT BETWEEN 1 AND 80
       OR p_step_id IS NULL OR length(p_step_id) NOT BETWEEN 1 AND 200
       OR p_connector_kind NOT IN ('local_evidence_reader', 'advisory_lookup', 'ticket_draft')
       OR p_approved_by IS NULL OR length(p_approved_by) NOT BETWEEN 1 AND 200
       OR p_approval_idempotency_key IS NULL OR length(p_approval_idempotency_key) NOT BETWEEN 1 AND 200
       OR p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 1 AND 200
       OR p_request_digest IS NULL OR octet_length(p_request_digest) <> 32
    THEN
        RAISE EXCEPTION 'invalid connector dispatch intent';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(
        p_tenant_id || ':' || p_workflow_id || ':' || p_workflow_version || ':' || p_step_id, 0
    ));
    IF EXISTS (
        SELECT 1 FROM aegis_authority.connector_dispatch_revocations
         WHERE tenant_id = p_tenant_id AND workflow_id = p_workflow_id
           AND workflow_version = p_workflow_version AND step_id = p_step_id
    ) THEN
        RAISE EXCEPTION 'connector dispatch scope revoked';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(
        p_tenant_id || ':dispatch-idempotency:' || p_idempotency_key, 0
    ));
    SELECT * INTO v_existing
      FROM aegis_authority.connector_dispatch_intents
     WHERE tenant_id = p_tenant_id AND idempotency_key = p_idempotency_key
     FOR UPDATE;
    IF FOUND THEN
        IF v_existing.request_digest <> p_request_digest
           OR v_existing.workflow_id <> p_workflow_id
           OR v_existing.workflow_version <> p_workflow_version
           OR v_existing.step_id <> p_step_id
           OR v_existing.connector_kind <> p_connector_kind
        THEN
            RAISE EXCEPTION 'connector dispatch idempotency key conflict';
        END IF;
        RETURN 'replayed';
    END IF;

    INSERT INTO aegis_authority.connector_dispatch_intents (
        tenant_id, execution_id, workflow_id, workflow_version, step_id,
        connector_kind, approved_by, approval_idempotency_key,
        idempotency_key, request_digest
    ) VALUES (
        p_tenant_id, p_execution_id, p_workflow_id, p_workflow_version, p_step_id,
        p_connector_kind, p_approved_by, p_approval_idempotency_key,
        p_idempotency_key, p_request_digest
    );
    RETURN 'created';
END;
$dispatch$;

REVOKE ALL ON FUNCTION aegis_authority.revoke_connector_dispatch_scope(text, text, text, text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.record_connector_dispatch_intent(text, text, text, text, text, text, text, text, text, bytea) FROM PUBLIC;

COMMIT;
