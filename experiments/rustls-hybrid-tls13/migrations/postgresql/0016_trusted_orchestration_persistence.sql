-- Durable, tenant-isolated persistence for governed orchestration.
-- Tenant identity is resolved only from authenticated session_user via M1.
BEGIN;

CREATE TABLE aegis_authority.orchestration_workflows (
    tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
    workflow_id text NOT NULL CHECK (length(workflow_id) BETWEEN 1 AND 160),
    workflow_version text NOT NULL CHECK (length(workflow_version) BETWEEN 1 AND 80),
    workflow jsonb NOT NULL CHECK (
        jsonb_typeof(workflow) = 'object'
        AND jsonb_typeof(workflow->'steps') = 'array'
        AND jsonb_typeof(workflow->'permissions') = 'array'
        AND workflow->>'dry_run' = 'true'
        AND workflow->>'execution_enabled' = 'false'
    ),
    status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','active','disabled')),
    created_by name NOT NULL DEFAULT session_user,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, workflow_id, workflow_version)
);

CREATE FUNCTION aegis_authority.guard_orchestration_workflow()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, aegis_authority
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'draft' OR NEW.created_by <> session_user THEN
            RAISE EXCEPTION 'orchestration workflows must be created as drafts by the authenticated login'
                USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.workflow_id IS DISTINCT FROM OLD.workflow_id
       OR NEW.workflow_version IS DISTINCT FROM OLD.workflow_version
       OR NEW.workflow IS DISTINCT FROM OLD.workflow
       OR NEW.created_by IS DISTINCT FROM OLD.created_by
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'orchestration workflow versions are immutable'
            USING ERRCODE = '55000';
    END IF;
    IF NOT ((OLD.status = 'draft' AND NEW.status = 'active')
         OR (OLD.status = 'active' AND NEW.status = 'disabled')) THEN
        RAISE EXCEPTION 'invalid orchestration workflow lifecycle transition'
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.guard_orchestration_workflow() FROM PUBLIC;
CREATE TRIGGER orchestration_workflow_guard
BEFORE INSERT OR UPDATE ON aegis_authority.orchestration_workflows
FOR EACH ROW EXECUTE FUNCTION aegis_authority.guard_orchestration_workflow();

CREATE TABLE aegis_authority.orchestration_audit_events (
    tenant_id text NOT NULL,
    event_id uuid NOT NULL,
    workflow_id text NOT NULL,
    workflow_version text NOT NULL,
    sequence bigint GENERATED ALWAYS AS IDENTITY,
    event_kind text NOT NULL CHECK (event_kind IN (
        'workflow_planned','approval_requested','approval_granted',
        'approval_rejected','dry_run_completed'
    )),
    step_id text,
    actor_id text NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 200),
    actor_database_role name NOT NULL DEFAULT session_user,
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 240),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, event_id),
    UNIQUE (tenant_id, workflow_id, workflow_version, idempotency_key),
    UNIQUE (tenant_id, workflow_id, workflow_version, sequence),
    FOREIGN KEY (tenant_id, workflow_id, workflow_version)
        REFERENCES aegis_authority.orchestration_workflows
            (tenant_id, workflow_id, workflow_version),
    CHECK (
        (event_kind IN ('approval_requested','approval_granted','approval_rejected')
            AND step_id IS NOT NULL AND length(step_id) BETWEEN 1 AND 160)
        OR
        (event_kind IN ('workflow_planned','dry_run_completed') AND step_id IS NULL)
    )
);

CREATE FUNCTION aegis_authority.validate_orchestration_audit_event()
RETURNS trigger LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, aegis_authority
AS $$
DECLARE
    v_workflow jsonb;
BEGIN
    SELECT workflow INTO v_workflow
      FROM aegis_authority.orchestration_workflows
     WHERE tenant_id = NEW.tenant_id
       AND workflow_id = NEW.workflow_id
       AND workflow_version = NEW.workflow_version
       AND status = 'active';
    IF v_workflow IS NULL THEN
        RAISE EXCEPTION 'audit event requires an active workflow version'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.event_kind IN ('approval_requested','approval_granted','approval_rejected')
       AND NOT EXISTS (
           SELECT 1
             FROM jsonb_array_elements(v_workflow->'steps') AS step
            WHERE step->>'id' = NEW.step_id
       ) THEN
        RAISE EXCEPTION 'audit event references an unknown workflow step'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.actor_database_role <> session_user THEN
        RAISE EXCEPTION 'audit actor database identity must match authenticated login'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.validate_orchestration_audit_event() FROM PUBLIC;
CREATE TRIGGER orchestration_audit_event_validate
BEFORE INSERT ON aegis_authority.orchestration_audit_events
FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_orchestration_audit_event();

CREATE FUNCTION aegis_authority.reject_orchestration_evidence_mutation()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, aegis_authority
AS $$
BEGIN
    RAISE EXCEPTION 'orchestration audit and approval evidence is append-only'
        USING ERRCODE = '55000';
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.reject_orchestration_evidence_mutation() FROM PUBLIC;
CREATE TRIGGER orchestration_audit_events_append_only
BEFORE UPDATE OR DELETE ON aegis_authority.orchestration_audit_events
FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_evidence_mutation();

CREATE TABLE aegis_authority.orchestration_approval_requests (
    tenant_id text NOT NULL,
    approval_id uuid NOT NULL,
    workflow_id text NOT NULL,
    workflow_version text NOT NULL,
    step_id text NOT NULL CHECK (length(step_id) BETWEEN 1 AND 160),
    requested_by name NOT NULL DEFAULT session_user,
    request_reason text NOT NULL CHECK (length(request_reason) BETWEEN 1 AND 1000),
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 240),
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, approval_id),
    UNIQUE (tenant_id, idempotency_key),
    FOREIGN KEY (tenant_id, workflow_id, workflow_version)
        REFERENCES aegis_authority.orchestration_workflows
            (tenant_id, workflow_id, workflow_version)
);

CREATE FUNCTION aegis_authority.validate_orchestration_approval_request()
RETURNS trigger LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, aegis_authority
AS $$
DECLARE
    v_workflow jsonb;
    v_status text;
BEGIN
    SELECT workflow, status INTO v_workflow, v_status
      FROM aegis_authority.orchestration_workflows
     WHERE tenant_id = NEW.tenant_id
       AND workflow_id = NEW.workflow_id
       AND workflow_version = NEW.workflow_version;
    IF v_status IS DISTINCT FROM 'active' THEN
        RAISE EXCEPTION 'approval request requires an active workflow version'
            USING ERRCODE = '55000';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM jsonb_array_elements(v_workflow->'steps') AS step
         WHERE step->>'id' = NEW.step_id
           AND step->>'requires_human_approval' = 'true'
    ) THEN
        RAISE EXCEPTION 'approval request must reference a step requiring human approval'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.requested_by <> session_user THEN
        RAISE EXCEPTION 'approval requester must match authenticated login'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.validate_orchestration_approval_request() FROM PUBLIC;
CREATE TRIGGER orchestration_approval_request_validate
BEFORE INSERT ON aegis_authority.orchestration_approval_requests
FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_orchestration_approval_request();

CREATE TABLE aegis_authority.orchestration_approval_decisions (
    tenant_id text NOT NULL,
    decision_id uuid NOT NULL,
    approval_id uuid NOT NULL,
    decision text NOT NULL CHECK (decision IN ('approved','rejected')),
    decided_by name NOT NULL DEFAULT session_user,
    decision_reason text NOT NULL CHECK (length(decision_reason) BETWEEN 1 AND 1000),
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 240),
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, decision_id),
    UNIQUE (tenant_id, approval_id),
    UNIQUE (tenant_id, idempotency_key),
    FOREIGN KEY (tenant_id, approval_id)
        REFERENCES aegis_authority.orchestration_approval_requests
            (tenant_id, approval_id)
);

CREATE FUNCTION aegis_authority.validate_orchestration_approval_decision()
RETURNS trigger LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, aegis_authority
AS $$
DECLARE
    v_requester name;
BEGIN
    SELECT requested_by INTO v_requester
      FROM aegis_authority.orchestration_approval_requests
     WHERE tenant_id = NEW.tenant_id AND approval_id = NEW.approval_id
     FOR UPDATE;
    IF v_requester IS NULL THEN
        RAISE EXCEPTION 'approval request does not exist'
            USING ERRCODE = '23503';
    END IF;
    IF v_requester = session_user OR NEW.decided_by = session_user THEN
        RAISE EXCEPTION 'requester cannot approve or reject their own request'
            USING ERRCODE = '42501';
    END IF;
    IF NEW.decided_by <> session_user THEN
        RAISE EXCEPTION 'approval decision actor must match authenticated login'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.validate_orchestration_approval_decision() FROM PUBLIC;
CREATE TRIGGER orchestration_approval_decision_validate
BEFORE INSERT ON aegis_authority.orchestration_approval_decisions
FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_orchestration_approval_decision();

CREATE TRIGGER orchestration_approval_requests_append_only
BEFORE UPDATE OR DELETE ON aegis_authority.orchestration_approval_requests
FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_evidence_mutation();
CREATE TRIGGER orchestration_approval_decisions_append_only
BEFORE UPDATE OR DELETE ON aegis_authority.orchestration_approval_decisions
FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_evidence_mutation();

DO $policies$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'orchestration_workflows',
        'orchestration_audit_events',
        'orchestration_approval_requests',
        'orchestration_approval_decisions'
    ] LOOP
        EXECUTE format('ALTER TABLE aegis_authority.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE aegis_authority.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY %I ON aegis_authority.%I USING (tenant_id = aegis_authority.current_tenant_id()) WITH CHECK (tenant_id = aegis_authority.current_tenant_id())',
            t || '_tenant_isolation', t
        );
        EXECUTE format('REVOKE ALL ON aegis_authority.%I FROM PUBLIC', t);
    END LOOP;
END;
$policies$;

GRANT SELECT, INSERT (tenant_id, workflow_id, workflow_version, workflow, status)
    ON aegis_authority.orchestration_workflows TO snarg_tenant_runtime;
GRANT UPDATE (status)
    ON aegis_authority.orchestration_workflows TO snarg_tenant_runtime;
GRANT SELECT, INSERT (tenant_id, event_id, workflow_id, workflow_version, event_kind, step_id, actor_id, idempotency_key)
    ON aegis_authority.orchestration_audit_events TO snarg_tenant_runtime;
GRANT SELECT, INSERT (tenant_id, approval_id, workflow_id, workflow_version, step_id, request_reason, idempotency_key)
    ON aegis_authority.orchestration_approval_requests TO snarg_tenant_runtime;
GRANT SELECT, INSERT (tenant_id, decision_id, approval_id, decision, decision_reason, idempotency_key)
    ON aegis_authority.orchestration_approval_decisions TO snarg_tenant_runtime;

COMMIT;
