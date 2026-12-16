BEGIN;

-- M5 records tenant-scoped playbook definitions and proposed runs. This is
-- an approval/evidence foundation only: it deliberately has no executor.
CREATE TABLE aegis_authority.playbook_definitions (
 tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
 playbook_id uuid NOT NULL,
 playbook_key text NOT NULL CHECK (length(playbook_key) BETWEEN 1 AND 120),
 version integer NOT NULL CHECK (version > 0),
 title text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
 status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','active','disabled')),
 definition jsonb NOT NULL CHECK (
  jsonb_typeof(definition) = 'object'
  AND jsonb_typeof(definition->'trigger') = 'object'
  AND jsonb_typeof(definition->'proposed_actions') = 'array'
 ),
 created_by text NOT NULL DEFAULT session_user,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, playbook_id),
 UNIQUE (tenant_id, playbook_key, version)
);
CREATE INDEX playbook_definitions_active_idx
 ON aegis_authority.playbook_definitions (tenant_id, playbook_key, version DESC)
 WHERE status = 'active';

CREATE FUNCTION aegis_authority.enforce_playbook_definition_create()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, aegis_authority
AS $$
BEGIN
 IF NEW.status <> 'draft' OR NEW.created_by <> session_user THEN
  RAISE EXCEPTION 'playbook versions must be created as drafts by the authenticated login'
   USING ERRCODE = '42501';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.enforce_playbook_definition_create() FROM PUBLIC;
CREATE TRIGGER playbook_definition_create_guard
 BEFORE INSERT ON aegis_authority.playbook_definitions
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.enforce_playbook_definition_create();

CREATE TABLE aegis_authority.playbook_run_requests (
 tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
 run_id uuid NOT NULL,
 playbook_id uuid NOT NULL,
 case_id uuid,
 requested_by text NOT NULL DEFAULT session_user,
 request_reason text NOT NULL CHECK (length(request_reason) BETWEEN 1 AND 1000),
 proposed_actions jsonb NOT NULL CHECK (
  jsonb_typeof(proposed_actions) = 'array'
  AND jsonb_array_length(proposed_actions) BETWEEN 1 AND 20
 ),
 evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) = 32),
 requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, run_id),
 FOREIGN KEY (tenant_id, playbook_id)
  REFERENCES aegis_authority.playbook_definitions (tenant_id, playbook_id),
 FOREIGN KEY (tenant_id, case_id)
  REFERENCES aegis_authority.investigation_cases (tenant_id, case_id)
);
CREATE INDEX playbook_run_requests_case_idx
 ON aegis_authority.playbook_run_requests (tenant_id, case_id, requested_at DESC);

CREATE FUNCTION aegis_authority.validate_playbook_run_request()
RETURNS trigger LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, aegis_authority
AS $$
DECLARE
 v_status text;
 v_actions jsonb;
BEGIN
 SELECT status, definition->'proposed_actions'
 INTO v_status, v_actions
 FROM aegis_authority.playbook_definitions
 WHERE tenant_id = NEW.tenant_id AND playbook_id = NEW.playbook_id;
 IF v_status IS DISTINCT FROM 'active' THEN
  RAISE EXCEPTION 'playbook must be active for run request'
   USING ERRCODE = '55000';
 END IF;
 IF NEW.proposed_actions IS DISTINCT FROM v_actions THEN
  RAISE EXCEPTION 'run proposal must exactly match the approved playbook definition'
   USING ERRCODE = '23514';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.validate_playbook_run_request() FROM PUBLIC;
CREATE TRIGGER playbook_run_request_definition_guard
 BEFORE INSERT ON aegis_authority.playbook_run_requests
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_playbook_run_request();

-- Approval is a separate, append-only decision. A different database login
-- must approve/reject a request; the request itself never becomes executable.
CREATE TABLE aegis_authority.playbook_run_approvals (
 tenant_id text NOT NULL,
 approval_id uuid NOT NULL,
 run_id uuid NOT NULL,
 decision text NOT NULL CHECK (decision IN ('approved','rejected')),
 decided_by text NOT NULL DEFAULT session_user,
 decision_reason text NOT NULL CHECK (length(decision_reason) BETWEEN 1 AND 1000),
 decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, approval_id),
 FOREIGN KEY (tenant_id, run_id)
  REFERENCES aegis_authority.playbook_run_requests (tenant_id, run_id),
 CHECK (decided_by <> '')
);
CREATE INDEX playbook_run_approvals_run_idx
 ON aegis_authority.playbook_run_approvals (tenant_id, run_id, decided_at DESC);

DO $$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY[
  'playbook_definitions',
  'playbook_run_requests',
  'playbook_run_approvals'
 ] LOOP
  EXECUTE format('ALTER TABLE aegis_authority.%I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE aegis_authority.%I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format(
   'CREATE POLICY %I ON aegis_authority.%I USING (tenant_id = aegis_authority.current_tenant_id()) WITH CHECK (tenant_id = aegis_authority.current_tenant_id())',
   t || '_tenant_isolation', t
  );
 END LOOP;
END;
$$;

REVOKE ALL ON aegis_authority.playbook_definitions FROM PUBLIC;
REVOKE ALL ON aegis_authority.playbook_run_requests FROM PUBLIC;
REVOKE ALL ON aegis_authority.playbook_run_approvals FROM PUBLIC;
GRANT SELECT, INSERT (tenant_id, playbook_id, playbook_key, version, title, status, definition)
 ON aegis_authority.playbook_definitions TO snarg_tenant_runtime;
GRANT UPDATE (status)
 ON aegis_authority.playbook_definitions TO snarg_tenant_runtime;
GRANT SELECT, INSERT (tenant_id, run_id, playbook_id, case_id, request_reason, proposed_actions, evidence_digest)
 ON aegis_authority.playbook_run_requests TO snarg_tenant_runtime;
GRANT SELECT, INSERT (tenant_id, approval_id, run_id, decision, decision_reason)
 ON aegis_authority.playbook_run_approvals TO snarg_tenant_runtime;

CREATE FUNCTION aegis_authority.reject_playbook_evidence_mutation()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, aegis_authority
AS $$
BEGIN
 RAISE EXCEPTION 'playbook run and approval evidence is append-only'
  USING ERRCODE = '55000';
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.reject_playbook_evidence_mutation() FROM PUBLIC;

CREATE FUNCTION aegis_authority.enforce_playbook_status_transition()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, aegis_authority
AS $$
BEGIN
 IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
    OR NEW.playbook_id IS DISTINCT FROM OLD.playbook_id
    OR NEW.playbook_key IS DISTINCT FROM OLD.playbook_key
    OR NEW.version IS DISTINCT FROM OLD.version
    OR NEW.title IS DISTINCT FROM OLD.title
    OR NEW.definition IS DISTINCT FROM OLD.definition
    OR NEW.created_by IS DISTINCT FROM OLD.created_by
    OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
  RAISE EXCEPTION 'playbook definition versions are immutable'
   USING ERRCODE = '55000';
 END IF;
 IF NOT ((OLD.status = 'draft' AND NEW.status = 'active')
      OR (OLD.status = 'active' AND NEW.status = 'disabled')) THEN
  RAISE EXCEPTION 'invalid playbook lifecycle transition'
   USING ERRCODE = '55000';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.enforce_playbook_status_transition() FROM PUBLIC;
CREATE TRIGGER playbook_definition_status_transition
 BEFORE UPDATE ON aegis_authority.playbook_definitions
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.enforce_playbook_status_transition();
CREATE TRIGGER playbook_run_requests_append_only
 BEFORE UPDATE OR DELETE ON aegis_authority.playbook_run_requests
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_playbook_evidence_mutation();
CREATE TRIGGER playbook_run_approvals_append_only
 BEFORE UPDATE OR DELETE ON aegis_authority.playbook_run_approvals
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_playbook_evidence_mutation();

-- Approval evidence must be attributable to a different authenticated
-- PostgreSQL login than the one that requested the run.
CREATE FUNCTION aegis_authority.enforce_playbook_two_person_approval()
RETURNS trigger LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, aegis_authority
AS $$
DECLARE
 v_requester text;
BEGIN
 SELECT requested_by INTO v_requester
 FROM aegis_authority.playbook_run_requests
 WHERE tenant_id = NEW.tenant_id AND run_id = NEW.run_id;
 IF v_requester IS NULL THEN
  RAISE EXCEPTION 'playbook run request not found for authenticated tenant'
   USING ERRCODE = 'P0002';
 END IF;
 IF NEW.decided_by <> session_user OR NEW.decided_by = v_requester THEN
  RAISE EXCEPTION 'playbook approval requires a distinct authenticated database login'
   USING ERRCODE = '42501';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.enforce_playbook_two_person_approval() FROM PUBLIC;
CREATE TRIGGER playbook_run_approval_two_person
 BEFORE INSERT ON aegis_authority.playbook_run_approvals
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.enforce_playbook_two_person_approval();

COMMIT;
