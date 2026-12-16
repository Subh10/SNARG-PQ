-- M9: durable pre-execution revalidation evidence. This is not a dispatch permission.
BEGIN;

CREATE TABLE aegis_authority.orchestration_preflight_checks (
    tenant_id text NOT NULL,
    check_id uuid NOT NULL,
    run_id uuid NOT NULL,
    workflow_id text NOT NULL,
    workflow_version text NOT NULL,
    approval_id uuid NOT NULL,
    step_id text NOT NULL,
    lease_owner name NOT NULL,
    fencing_token bigint NOT NULL CHECK (fencing_token > 0),
    action_digest bytea NOT NULL CHECK (octet_length(action_digest) = 32),
    check_kind text NOT NULL DEFAULT 'preflight_only' CHECK (check_kind = 'preflight_only'),
    checked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, check_id),
    UNIQUE (tenant_id, run_id, fencing_token),
    FOREIGN KEY (tenant_id, run_id)
      REFERENCES aegis_authority.orchestration_run_requests (tenant_id, run_id)
);

CREATE FUNCTION aegis_authority.validate_orchestration_preflight_check()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, aegis_authority
AS $$
DECLARE
    v_run aegis_authority.orchestration_run_requests%ROWTYPE;
    v_decision text;
    v_workflow jsonb;
    v_workflow_status text;
    v_approval_workflow_id text;
    v_approval_workflow_version text;
    v_approval_step_id text;
BEGIN
    SELECT * INTO v_run
      FROM aegis_authority.orchestration_run_requests
     WHERE tenant_id = NEW.tenant_id AND run_id = NEW.run_id;
    IF NOT FOUND
       OR v_run.status <> 'leased'
       OR v_run.lease_owner <> session_user
       OR NEW.lease_owner <> session_user
       OR v_run.lease_owner IS DISTINCT FROM NEW.lease_owner
       OR v_run.fencing_token <> NEW.fencing_token
       OR v_run.lease_expires_at <= clock_timestamp()
       OR v_run.action_digest IS DISTINCT FROM NEW.action_digest
       OR v_run.workflow_id IS DISTINCT FROM NEW.workflow_id
       OR v_run.workflow_version IS DISTINCT FROM NEW.workflow_version
       OR v_run.approval_id IS DISTINCT FROM NEW.approval_id
       OR v_run.step_id IS DISTINCT FROM NEW.step_id THEN
        RAISE EXCEPTION 'preflight requires the current, unexpired authenticated lease and exact immutable proposal binding'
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
      RAISE EXCEPTION 'preflight requires the exact approved workflow version and step'
        USING ERRCODE = '42501';
    END IF;

    SELECT workflow, status INTO v_workflow, v_workflow_status
      FROM aegis_authority.orchestration_workflows
     WHERE tenant_id = NEW.tenant_id
       AND workflow_id = NEW.workflow_id
       AND workflow_version = NEW.workflow_version;
    IF v_workflow_status IS DISTINCT FROM 'active'
       OR v_workflow->>'dry_run' IS DISTINCT FROM 'true'
       OR v_workflow->>'execution_enabled' IS DISTINCT FROM 'false'
       OR NOT EXISTS (
          SELECT 1 FROM jsonb_array_elements(v_workflow->'steps') step
           WHERE step->>'id' = NEW.step_id
             AND step->>'requires_human_approval' = 'true'
       ) THEN
      RAISE EXCEPTION 'preflight requires an active dry-run workflow with execution disabled and an approval-gated step'
        USING ERRCODE = '42501';
    END IF;
    IF NEW.checked_at > clock_timestamp() OR NEW.check_kind <> 'preflight_only' THEN
      RAISE EXCEPTION 'invalid preflight evidence metadata' USING ERRCODE = '22023';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.validate_orchestration_preflight_check() FROM PUBLIC;
CREATE TRIGGER orchestration_preflight_check_guard
BEFORE INSERT ON aegis_authority.orchestration_preflight_checks
FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_orchestration_preflight_check();
CREATE TRIGGER orchestration_preflight_checks_append_only
BEFORE UPDATE OR DELETE ON aegis_authority.orchestration_preflight_checks
FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_evidence_mutation();

ALTER TABLE aegis_authority.orchestration_preflight_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.orchestration_preflight_checks FORCE ROW LEVEL SECURITY;
CREATE POLICY orchestration_preflight_checks_tenant_isolation
 ON aegis_authority.orchestration_preflight_checks
 USING (tenant_id = aegis_authority.current_tenant_id())
 WITH CHECK (tenant_id = aegis_authority.current_tenant_id());
REVOKE ALL ON aegis_authority.orchestration_preflight_checks FROM PUBLIC;
GRANT SELECT, INSERT (tenant_id, check_id, run_id, workflow_id, workflow_version,
  approval_id, step_id, lease_owner, fencing_token, action_digest, check_kind)
 ON aegis_authority.orchestration_preflight_checks TO snarg_tenant_runtime;

COMMIT;
