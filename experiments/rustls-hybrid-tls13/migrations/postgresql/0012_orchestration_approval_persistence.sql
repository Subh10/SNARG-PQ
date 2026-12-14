-- Durable tenant-scoped approval requests and immutable decisions.
-- Requests and decisions are written only through the SECURITY DEFINER functions.
BEGIN;

CREATE TABLE aegis_authority.orchestration_approval_requests (
    tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
    workflow_id text NOT NULL CHECK (length(workflow_id) BETWEEN 1 AND 200),
    workflow_version text NOT NULL CHECK (length(workflow_version) BETWEEN 1 AND 80),
    step_id text NOT NULL CHECK (length(step_id) BETWEEN 1 AND 200),
    request_id uuid NOT NULL UNIQUE,
    requested_by text NOT NULL CHECK (length(requested_by) BETWEEN 1 AND 200),
    request_idempotency_key text NOT NULL CHECK (length(request_idempotency_key) BETWEEN 1 AND 200),
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'rejected')),
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    decided_at timestamptz,
    PRIMARY KEY (tenant_id, workflow_id, workflow_version, step_id),
    UNIQUE (tenant_id, workflow_id, workflow_version, request_idempotency_key),
    FOREIGN KEY (tenant_id, workflow_id, workflow_version)
        REFERENCES aegis_authority.orchestration_audit_streams
            (tenant_id, workflow_id, workflow_version)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK ((status = 'pending') = (decided_at IS NULL))
);

CREATE TABLE aegis_authority.orchestration_approval_decisions (
    tenant_id text NOT NULL,
    workflow_id text NOT NULL,
    workflow_version text NOT NULL,
    step_id text NOT NULL,
    request_id uuid NOT NULL UNIQUE,
    decision text NOT NULL CHECK (decision IN ('approved', 'rejected')),
    actor_id text NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 200),
    decided_at timestamptz NOT NULL,
    reason text NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 2000),
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
    PRIMARY KEY (tenant_id, workflow_id, workflow_version, step_id),
    UNIQUE (tenant_id, workflow_id, workflow_version, idempotency_key),
    FOREIGN KEY (tenant_id, workflow_id, workflow_version, step_id)
        REFERENCES aegis_authority.orchestration_approval_requests
            (tenant_id, workflow_id, workflow_version, step_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE FUNCTION aegis_authority.reject_orchestration_approval_decision_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'orchestration approval decisions are immutable';
END;
$$;

CREATE TRIGGER orchestration_approval_decisions_no_update_delete
    BEFORE UPDATE OR DELETE ON aegis_authority.orchestration_approval_decisions
    FOR EACH ROW EXECUTE FUNCTION
        aegis_authority.reject_orchestration_approval_decision_mutation();

CREATE FUNCTION aegis_authority.request_orchestration_approval(
    p_request_id uuid,
    p_tenant_id text,
    p_workflow_id text,
    p_workflow_version text,
    p_step_id text,
    p_requested_by text,
    p_idempotency_key text
)
RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $request$
DECLARE
    v_tenant text;
    v_requested_at timestamptz;
BEGIN
    v_tenant := nullif(current_setting('aegis.tenant_id', true), '');
    IF v_tenant IS NULL OR v_tenant <> p_tenant_id THEN
        RAISE EXCEPTION 'tenant context mismatch';
    END IF;
    IF p_request_id IS NULL
       OR p_workflow_id IS NULL OR length(p_workflow_id) NOT BETWEEN 1 AND 200
       OR p_workflow_version IS NULL OR length(p_workflow_version) NOT BETWEEN 1 AND 80
       OR p_step_id IS NULL OR length(p_step_id) NOT BETWEEN 1 AND 200
       OR p_requested_by IS NULL OR length(p_requested_by) NOT BETWEEN 1 AND 200
       OR p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 1 AND 200
    THEN
        RAISE EXCEPTION 'invalid orchestration approval request';
    END IF;

    INSERT INTO aegis_authority.orchestration_audit_streams (
        tenant_id, workflow_id, workflow_version
    ) VALUES (p_tenant_id, p_workflow_id, p_workflow_version)
    ON CONFLICT (tenant_id, workflow_id, workflow_version) DO NOTHING;

    INSERT INTO aegis_authority.orchestration_approval_requests (
        tenant_id, workflow_id, workflow_version, step_id, request_id,
        requested_by, request_idempotency_key
    ) VALUES (
        p_tenant_id, p_workflow_id, p_workflow_version, p_step_id, p_request_id,
        p_requested_by, p_idempotency_key
    ) RETURNING requested_at INTO v_requested_at;

    PERFORM aegis_authority.append_orchestration_audit_event(
        p_request_id, p_tenant_id, p_workflow_id, p_workflow_version,
        'approval_requested', p_step_id, p_requested_by, p_idempotency_key
    );
    RETURN v_requested_at;
END;
$request$;

CREATE FUNCTION aegis_authority.decide_orchestration_approval(
    p_event_id uuid,
    p_tenant_id text,
    p_workflow_id text,
    p_workflow_version text,
    p_step_id text,
    p_actor_id text,
    p_decision text,
    p_reason text,
    p_idempotency_key text
)
RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $decision$
DECLARE
    v_tenant text;
    v_request aegis_authority.orchestration_approval_requests%ROWTYPE;
    v_decided_at timestamptz;
    v_event_kind text;
BEGIN
    v_tenant := nullif(current_setting('aegis.tenant_id', true), '');
    IF v_tenant IS NULL OR v_tenant <> p_tenant_id THEN
        RAISE EXCEPTION 'tenant context mismatch';
    END IF;
    IF p_event_id IS NULL
       OR p_workflow_id IS NULL OR length(p_workflow_id) NOT BETWEEN 1 AND 200
       OR p_workflow_version IS NULL OR length(p_workflow_version) NOT BETWEEN 1 AND 80
       OR p_step_id IS NULL OR length(p_step_id) NOT BETWEEN 1 AND 200
       OR p_actor_id IS NULL OR length(p_actor_id) NOT BETWEEN 1 AND 200
       OR p_decision NOT IN ('approved', 'rejected')
       OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 2000
       OR p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 1 AND 200
    THEN
        RAISE EXCEPTION 'invalid orchestration approval decision';
    END IF;

    SELECT * INTO v_request
      FROM aegis_authority.orchestration_approval_requests
     WHERE tenant_id = p_tenant_id
       AND workflow_id = p_workflow_id
       AND workflow_version = p_workflow_version
       AND step_id = p_step_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'orchestration approval request not found';
    END IF;
    IF v_request.status <> 'pending' THEN
        RAISE EXCEPTION 'orchestration approval request already decided';
    END IF;
    IF v_request.requested_by = p_actor_id THEN
        RAISE EXCEPTION 'requester cannot decide their own approval request';
    END IF;

    v_decided_at := clock_timestamp();
    UPDATE aegis_authority.orchestration_approval_requests
       SET status = p_decision, decided_at = v_decided_at
     WHERE tenant_id = p_tenant_id
       AND workflow_id = p_workflow_id
       AND workflow_version = p_workflow_version
       AND step_id = p_step_id;

    INSERT INTO aegis_authority.orchestration_approval_decisions (
        tenant_id, workflow_id, workflow_version, step_id, request_id,
        decision, actor_id, decided_at, reason, idempotency_key
    ) VALUES (
        p_tenant_id, p_workflow_id, p_workflow_version, p_step_id, v_request.request_id,
        p_decision, p_actor_id, v_decided_at, p_reason, p_idempotency_key
    );

    v_event_kind := CASE p_decision
        WHEN 'approved' THEN 'approval_granted'
        ELSE 'approval_rejected'
    END;
    PERFORM aegis_authority.append_orchestration_audit_event(
        p_event_id, p_tenant_id, p_workflow_id, p_workflow_version,
        v_event_kind, p_step_id, p_actor_id, p_idempotency_key
    );
    RETURN v_decided_at;
END;
$decision$;

REVOKE ALL ON FUNCTION aegis_authority.request_orchestration_approval(
    uuid, text, text, text, text, text, text
) FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.decide_orchestration_approval(
    uuid, text, text, text, text, text, text, text, text
) FROM PUBLIC;

DO $rls$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'orchestration_approval_requests',
        'orchestration_approval_decisions'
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

COMMIT;
