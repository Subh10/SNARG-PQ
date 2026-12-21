-- Durable tenant-scoped human approval records for connector dispatch.
-- This stores approval metadata only; callers must authenticate actors and validate workflow definitions.
BEGIN;

CREATE TABLE aegis_authority.connector_approval_requests (
    tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
    workflow_id text NOT NULL CHECK (length(workflow_id) BETWEEN 1 AND 200),
    workflow_version text NOT NULL CHECK (length(workflow_version) BETWEEN 1 AND 80),
    step_id text NOT NULL CHECK (length(step_id) BETWEEN 1 AND 200),
    requested_by text NOT NULL CHECK (length(requested_by) BETWEEN 1 AND 200),
    request_idempotency_key text NOT NULL CHECK (length(request_idempotency_key) BETWEEN 1 AND 200),
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    decision text CHECK (decision IN ('approved', 'rejected')),
    decided_by text CHECK (decided_by IS NULL OR length(decided_by) BETWEEN 1 AND 200),
    decision_reason text CHECK (decision_reason IS NULL OR length(decision_reason) BETWEEN 1 AND 500),
    decision_idempotency_key text CHECK (decision_idempotency_key IS NULL OR length(decision_idempotency_key) BETWEEN 1 AND 200),
    decided_at timestamptz,
    PRIMARY KEY (tenant_id, workflow_id, workflow_version, step_id),
    UNIQUE (tenant_id, request_idempotency_key),
    UNIQUE (tenant_id, decision_idempotency_key),
    CHECK (
      (decision IS NULL AND decided_by IS NULL AND decision_reason IS NULL
       AND decision_idempotency_key IS NULL AND decided_at IS NULL)
      OR
      (decision IS NOT NULL AND decided_by IS NOT NULL AND decision_reason IS NOT NULL
       AND decision_idempotency_key IS NOT NULL AND decided_at IS NOT NULL)
    )
);

ALTER TABLE aegis_authority.connector_approval_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.connector_approval_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON aegis_authority.connector_approval_requests
 USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
 WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

CREATE FUNCTION aegis_authority.create_connector_approval_request(
    p_tenant_id text, p_workflow_id text, p_workflow_version text,
    p_step_id text, p_requested_by text, p_request_idempotency_key text
)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $request$
DECLARE v_existing aegis_authority.connector_approval_requests%ROWTYPE;
BEGIN
    IF nullif(current_setting('aegis.tenant_id', true), '') IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'tenant context mismatch';
    END IF;
    IF p_workflow_id IS NULL OR length(p_workflow_id) NOT BETWEEN 1 AND 200
       OR p_workflow_version IS NULL OR length(p_workflow_version) NOT BETWEEN 1 AND 80
       OR p_step_id IS NULL OR length(p_step_id) NOT BETWEEN 1 AND 200
       OR p_requested_by IS NULL OR length(p_requested_by) NOT BETWEEN 1 AND 200
       OR p_request_idempotency_key IS NULL OR length(p_request_idempotency_key) NOT BETWEEN 1 AND 200
    THEN RAISE EXCEPTION 'invalid connector approval request'; END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(
      p_tenant_id || ':approval:' || p_workflow_id || ':' || p_workflow_version || ':' || p_step_id, 0
    ));
    SELECT * INTO v_existing FROM aegis_authority.connector_approval_requests
     WHERE tenant_id=p_tenant_id AND workflow_id=p_workflow_id
       AND workflow_version=p_workflow_version AND step_id=p_step_id FOR UPDATE;
    IF FOUND THEN
      IF v_existing.request_idempotency_key = p_request_idempotency_key
         AND v_existing.requested_by = p_requested_by THEN RETURN 'replayed'; END IF;
      RAISE EXCEPTION 'connector approval request already exists';
    END IF;
    INSERT INTO aegis_authority.connector_approval_requests(
      tenant_id, workflow_id, workflow_version, step_id, requested_by, request_idempotency_key
    ) VALUES (p_tenant_id, p_workflow_id, p_workflow_version, p_step_id, p_requested_by, p_request_idempotency_key)
    ON CONFLICT DO NOTHING
    RETURNING * INTO v_existing;
    IF FOUND THEN
      RETURN 'created';
    END IF;

    -- Resolve idempotency-key replays after a conflict. DO NOTHING also
    -- handles concurrent identical requests without surfacing a unique error.
    SELECT * INTO v_existing
      FROM aegis_authority.connector_approval_requests
     WHERE tenant_id = p_tenant_id
       AND request_idempotency_key = p_request_idempotency_key
     FOR UPDATE;
    IF FOUND THEN
      IF v_existing.workflow_id = p_workflow_id
         AND v_existing.workflow_version = p_workflow_version
         AND v_existing.step_id = p_step_id
         AND v_existing.requested_by = p_requested_by THEN
        RETURN 'replayed';
      END IF;
      RAISE EXCEPTION 'connector approval idempotency key reused with different request';
    END IF;

    RAISE EXCEPTION 'connector approval request already exists';
END;
$request$;

CREATE FUNCTION aegis_authority.record_connector_approval_decision(
    p_tenant_id text, p_workflow_id text, p_workflow_version text,
    p_step_id text, p_decided_by text, p_decision text,
    p_reason text, p_decision_idempotency_key text
)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $decision$
DECLARE v_request aegis_authority.connector_approval_requests%ROWTYPE;
BEGIN
    IF nullif(current_setting('aegis.tenant_id', true), '') IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'tenant context mismatch';
    END IF;
    IF p_decided_by IS NULL OR length(p_decided_by) NOT BETWEEN 1 AND 200
       OR p_decided_by <> session_user
       OR p_decision NOT IN ('approved', 'rejected')
       OR p_reason IS NULL OR length(p_reason) NOT BETWEEN 1 AND 500
       OR p_decision_idempotency_key IS NULL OR length(p_decision_idempotency_key) NOT BETWEEN 1 AND 200
    THEN RAISE EXCEPTION 'invalid connector approval decision'; END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(
      p_tenant_id || ':approval:' || p_workflow_id || ':' || p_workflow_version || ':' || p_step_id, 0
    ));
    SELECT * INTO v_request FROM aegis_authority.connector_approval_requests
     WHERE tenant_id=p_tenant_id AND workflow_id=p_workflow_id
       AND workflow_version=p_workflow_version AND step_id=p_step_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'connector approval request not found'; END IF;
    IF p_decided_by <> session_user THEN RAISE EXCEPTION 'approver identity must match authenticated database principal'; END IF;
    IF v_request.requested_by = p_decided_by THEN RAISE EXCEPTION 'requester cannot approve own request'; END IF;
    IF v_request.decision IS NOT NULL THEN
      IF v_request.decision = p_decision AND v_request.decided_by = p_decided_by
         AND v_request.decision_reason = p_reason
         AND v_request.decision_idempotency_key = p_decision_idempotency_key THEN RETURN 'replayed'; END IF;
      RAISE EXCEPTION 'connector approval already decided';
    END IF;
    UPDATE aegis_authority.connector_approval_requests
       SET decision=p_decision, decided_by=p_decided_by, decision_reason=p_reason,
           decision_idempotency_key=p_decision_idempotency_key, decided_at=clock_timestamp()
     WHERE tenant_id=p_tenant_id AND workflow_id=p_workflow_id
       AND workflow_version=p_workflow_version AND step_id=p_step_id;
    RETURN 'recorded';
END;
$decision$;

-- This is the only intended dispatch entry point for runtime roles: it verifies the
-- durable approval tuple in the same transaction before delegating to the existing
-- intent/revocation fence. It still records intent only; it performs no connector I/O.
CREATE FUNCTION aegis_authority.record_approved_connector_dispatch_intent(
    p_tenant_id text, p_execution_id text, p_workflow_id text, p_workflow_version text,
    p_step_id text, p_connector_kind text, p_approved_by text,
    p_approval_idempotency_key text, p_idempotency_key text, p_request_digest bytea
)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $approved_dispatch$
DECLARE v_approval aegis_authority.connector_approval_requests%ROWTYPE;
BEGIN
    IF nullif(current_setting('aegis.tenant_id', true), '') IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'tenant context mismatch';
    END IF;
    SELECT * INTO v_approval FROM aegis_authority.connector_approval_requests
     WHERE tenant_id=p_tenant_id AND workflow_id=p_workflow_id
       AND workflow_version=p_workflow_version AND step_id=p_step_id;
    IF NOT FOUND OR v_approval.decision <> 'approved'
       OR v_approval.decided_by <> p_approved_by
       OR p_approved_by <> session_user
       OR v_approval.decision_idempotency_key <> p_approval_idempotency_key
    THEN RAISE EXCEPTION 'matching durable approval required'; END IF;

    RETURN aegis_authority.record_connector_dispatch_intent(
      p_tenant_id, p_execution_id, p_workflow_id, p_workflow_version, p_step_id,
      p_connector_kind, p_approved_by, p_approval_idempotency_key, p_idempotency_key, p_request_digest
    );
END;
$approved_dispatch$;

REVOKE ALL ON FUNCTION aegis_authority.create_connector_approval_request(text, text, text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.record_connector_approval_decision(text, text, text, text, text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.record_approved_connector_dispatch_intent(text, text, text, text, text, text, text, text, text, bytea) FROM PUBLIC;

COMMIT;
