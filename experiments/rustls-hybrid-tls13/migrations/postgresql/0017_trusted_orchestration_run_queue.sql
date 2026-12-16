-- Durable approval-bound orchestration run queue. No connector dispatch occurs here.
BEGIN;

CREATE TABLE aegis_authority.orchestration_run_requests (
    tenant_id text NOT NULL,
    run_id uuid NOT NULL,
    workflow_id text NOT NULL,
    workflow_version text NOT NULL,
    approval_id uuid NOT NULL,
    step_id text NOT NULL CHECK (length(step_id) BETWEEN 1 AND 160),
    action_proposal jsonb NOT NULL CHECK (jsonb_typeof(action_proposal) = 'object'),
    action_digest bytea NOT NULL CHECK (octet_length(action_digest) = 32),
    created_by name NOT NULL DEFAULT session_user,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','leased','cancelled')),
    lease_owner name,
    lease_expires_at timestamptz,
    fencing_token bigint NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
    PRIMARY KEY (tenant_id, run_id),
    UNIQUE (tenant_id, approval_id, step_id),
    FOREIGN KEY (tenant_id, workflow_id, workflow_version)
      REFERENCES aegis_authority.orchestration_workflows (tenant_id, workflow_id, workflow_version),
    FOREIGN KEY (tenant_id, approval_id)
      REFERENCES aegis_authority.orchestration_approval_decisions (tenant_id, approval_id),
    CHECK (
      (status = 'pending' AND lease_owner IS NULL AND lease_expires_at IS NULL AND fencing_token = 0)
      OR (status = 'leased' AND lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL AND fencing_token > 0)
      OR (status = 'cancelled' AND lease_owner IS NULL AND lease_expires_at IS NULL)
    )
);

CREATE FUNCTION aegis_authority.validate_orchestration_run_request()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, aegis_authority
AS $$
DECLARE
    v_decision text;
    v_approval_workflow_id text;
    v_approval_workflow_version text;
    v_approval_step_id text;
    v_workflow jsonb;
    v_status text;
BEGIN
    IF TG_OP = 'INSERT' THEN
      IF NEW.created_by <> session_user OR NEW.status <> 'pending'
         OR NEW.lease_owner IS NOT NULL OR NEW.lease_expires_at IS NOT NULL
         OR NEW.fencing_token <> 0 THEN
        RAISE EXCEPTION 'run requests must be created pending by the authenticated login'
          USING ERRCODE = '42501';
      END IF;
      SELECT d.decision, r.workflow_id, r.workflow_version, r.step_id
        INTO v_decision, v_approval_workflow_id, v_approval_workflow_version, v_approval_step_id
        FROM aegis_authority.orchestration_approval_decisions d
        JOIN aegis_authority.orchestration_approval_requests r
          ON r.tenant_id = d.tenant_id AND r.approval_id = d.approval_id
       WHERE d.tenant_id = NEW.tenant_id AND d.approval_id = NEW.approval_id;
      IF v_decision IS DISTINCT FROM 'approved'
         OR v_approval_workflow_id IS DISTINCT FROM NEW.workflow_id
         OR v_approval_workflow_version IS DISTINCT FROM NEW.workflow_version
         OR v_approval_step_id IS DISTINCT FROM NEW.step_id THEN
        RAISE EXCEPTION 'run request requires an approved decision for the exact workflow version and step'
          USING ERRCODE = '42501';
      END IF;
      SELECT w.workflow, w.status INTO v_workflow, v_status
        FROM aegis_authority.orchestration_workflows w
       WHERE w.tenant_id = NEW.tenant_id
         AND w.workflow_id = NEW.workflow_id
         AND w.workflow_version = NEW.workflow_version;
      IF v_status IS DISTINCT FROM 'active' OR NOT EXISTS (
        SELECT 1 FROM jsonb_array_elements(v_workflow->'steps') step
         WHERE step->>'id' = NEW.step_id
           AND step->>'requires_human_approval' = 'true'
      ) THEN
        RAISE EXCEPTION 'run request must match an active, approval-gated workflow step'
          USING ERRCODE = '42501';
      END IF;
      RETURN NEW;
    END IF;

    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.run_id IS DISTINCT FROM OLD.run_id
       OR NEW.workflow_id IS DISTINCT FROM OLD.workflow_id
       OR NEW.workflow_version IS DISTINCT FROM OLD.workflow_version
       OR NEW.approval_id IS DISTINCT FROM OLD.approval_id
       OR NEW.step_id IS DISTINCT FROM OLD.step_id
       OR NEW.action_proposal IS DISTINCT FROM OLD.action_proposal
       OR NEW.action_digest IS DISTINCT FROM OLD.action_digest
       OR NEW.created_by IS DISTINCT FROM OLD.created_by
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'run request proposal and approval binding are immutable'
        USING ERRCODE = '55000';
    END IF;

    IF NOT (
      (OLD.status = 'pending' AND NEW.status = 'leased'
        AND NEW.fencing_token = OLD.fencing_token + 1)
      OR
      (OLD.status = 'leased' AND OLD.lease_expires_at <= clock_timestamp()
        AND NEW.status = 'leased' AND NEW.fencing_token = OLD.fencing_token + 1)
      OR
      (OLD.status IN ('pending','leased') AND NEW.status = 'cancelled'
        AND NEW.lease_owner IS NULL AND NEW.lease_expires_at IS NULL
        AND NEW.fencing_token = OLD.fencing_token)
    ) THEN
      RAISE EXCEPTION 'invalid orchestration run lease transition'
        USING ERRCODE = '55000';
    END IF;
    IF NEW.status = 'leased'
       AND (NEW.lease_owner <> session_user OR NEW.lease_expires_at <= clock_timestamp()) THEN
      RAISE EXCEPTION 'lease owner must be the authenticated login with a future expiry'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.validate_orchestration_run_request() FROM PUBLIC;
CREATE TRIGGER orchestration_run_request_guard
BEFORE INSERT OR UPDATE ON aegis_authority.orchestration_run_requests
FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_orchestration_run_request();

CREATE TABLE aegis_authority.orchestration_run_lease_events (
    tenant_id text NOT NULL,
    event_id uuid NOT NULL,
    run_id uuid NOT NULL,
    fencing_token bigint NOT NULL CHECK (fencing_token > 0),
    lease_owner name NOT NULL,
    event_type text NOT NULL CHECK (event_type IN ('acquired','reclaimed','cancelled')),
    lease_expires_at timestamptz,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, event_id),
    UNIQUE (tenant_id, run_id, fencing_token),
    FOREIGN KEY (tenant_id, run_id)
      REFERENCES aegis_authority.orchestration_run_requests (tenant_id, run_id)
);
CREATE FUNCTION aegis_authority.validate_orchestration_run_lease_event()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, aegis_authority
AS $$
DECLARE
    v_owner name;
    v_token bigint;
    v_status text;
BEGIN
    SELECT lease_owner, fencing_token, status
      INTO v_owner, v_token, v_status
      FROM aegis_authority.orchestration_run_requests
     WHERE tenant_id = NEW.tenant_id AND run_id = NEW.run_id;
    IF v_status IS DISTINCT FROM 'leased'
       OR NEW.lease_owner <> session_user
       OR NEW.lease_owner IS DISTINCT FROM v_owner
       OR NEW.fencing_token <> v_token
       OR NEW.event_type NOT IN ('acquired','reclaimed') THEN
      RAISE EXCEPTION 'lease evidence must match the current authenticated lease'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.validate_orchestration_run_lease_event() FROM PUBLIC;
CREATE TRIGGER orchestration_run_lease_event_validate
BEFORE INSERT ON aegis_authority.orchestration_run_lease_events
FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_orchestration_run_lease_event();
CREATE TRIGGER orchestration_run_lease_events_append_only
BEFORE UPDATE OR DELETE ON aegis_authority.orchestration_run_lease_events
FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_evidence_mutation();

ALTER TABLE aegis_authority.orchestration_run_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.orchestration_run_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY orchestration_run_requests_tenant_isolation
 ON aegis_authority.orchestration_run_requests
 USING (tenant_id = aegis_authority.current_tenant_id())
 WITH CHECK (tenant_id = aegis_authority.current_tenant_id());
ALTER TABLE aegis_authority.orchestration_run_lease_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.orchestration_run_lease_events FORCE ROW LEVEL SECURITY;
CREATE POLICY orchestration_run_lease_events_tenant_isolation
 ON aegis_authority.orchestration_run_lease_events
 USING (tenant_id = aegis_authority.current_tenant_id())
 WITH CHECK (tenant_id = aegis_authority.current_tenant_id());
REVOKE ALL ON aegis_authority.orchestration_run_requests,
              aegis_authority.orchestration_run_lease_events FROM PUBLIC;

GRANT SELECT, INSERT (tenant_id, run_id, workflow_id, workflow_version, approval_id,
  step_id, action_proposal, action_digest)
 ON aegis_authority.orchestration_run_requests TO snarg_tenant_runtime;
GRANT UPDATE (status, lease_owner, lease_expires_at, fencing_token)
 ON aegis_authority.orchestration_run_requests TO snarg_tenant_runtime;
GRANT SELECT, INSERT (tenant_id, event_id, run_id, fencing_token, lease_owner,
  event_type, lease_expires_at)
 ON aegis_authority.orchestration_run_lease_events TO snarg_tenant_runtime;

COMMIT;
