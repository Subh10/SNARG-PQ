-- M12: append-only, tenant-scoped receipts for sanitized read-only evidence.
-- This records bounded sanitized output and integrity metadata only. It does not
-- execute connectors, create external effects, or authorize autonomous response.
BEGIN;
CREATE TABLE aegis_authority.orchestration_evidence_results (
 tenant_id text NOT NULL, result_id uuid NOT NULL, intent_id uuid NOT NULL,
 run_id uuid NOT NULL, grant_id uuid NOT NULL,
 fencing_token bigint NOT NULL CHECK (fencing_token > 0),
 action_digest bytea NOT NULL CHECK (octet_length(action_digest)=32),
 resource_path text NOT NULL CHECK (length(resource_path) BETWEEN 1 AND 512),
 source_sha256 bytea NOT NULL CHECK (octet_length(source_sha256)=32),
 sanitized_sha256 bytea NOT NULL CHECK (octet_length(sanitized_sha256)=32),
 original_bytes integer NOT NULL CHECK (original_bytes BETWEEN 0 AND 262144),
 sanitized_bytes integer NOT NULL CHECK (sanitized_bytes BETWEEN 0 AND 262144),
 redaction_count integer NOT NULL CHECK (redaction_count BETWEEN 0 AND 100000),
 sanitized_payload text NOT NULL,
 idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 240),
 recorded_by name NOT NULL DEFAULT session_user,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id,result_id),
 UNIQUE (tenant_id,idempotency_key),
 FOREIGN KEY (tenant_id,intent_id)
  REFERENCES aegis_authority.orchestration_dispatch_intents(tenant_id,intent_id),
 FOREIGN KEY (tenant_id,run_id)
  REFERENCES aegis_authority.orchestration_run_requests(tenant_id,run_id),
 CHECK (octet_length(convert_to(sanitized_payload,'UTF8'))=sanitized_bytes)
);
CREATE FUNCTION aegis_authority.validate_orchestration_evidence_result()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,aegis_authority
AS $$
DECLARE
 v_intent aegis_authority.orchestration_dispatch_intents%ROWTYPE;
 v_run aegis_authority.orchestration_run_requests%ROWTYPE;
 v_grant aegis_authority.orchestration_connector_grants%ROWTYPE;
 v_workflow jsonb;
 v_workflow_status text;
BEGIN
 IF NEW.recorded_by <> session_user
    OR octet_length(convert_to(NEW.sanitized_payload,'UTF8')) > 262144
    OR public.digest(convert_to(NEW.sanitized_payload,'UTF8'),'sha256') <> NEW.sanitized_sha256 THEN
  RAISE EXCEPTION 'evidence result requires authenticated writer and bounded digest-matched sanitized payload'
   USING ERRCODE='42501';
 END IF;
 SELECT * INTO v_intent FROM aegis_authority.orchestration_dispatch_intents
  WHERE tenant_id=NEW.tenant_id AND intent_id=NEW.intent_id;
 SELECT * INTO v_run FROM aegis_authority.orchestration_run_requests
  WHERE tenant_id=NEW.tenant_id AND run_id=NEW.run_id;
 SELECT * INTO v_grant FROM aegis_authority.orchestration_connector_grants
  WHERE tenant_id=NEW.tenant_id AND grant_id=NEW.grant_id;
 SELECT workflow,status INTO v_workflow,v_workflow_status
  FROM aegis_authority.orchestration_workflows
  WHERE tenant_id=v_intent.tenant_id
    AND workflow_id=v_intent.workflow_id
    AND workflow_version=v_intent.workflow_version;
 IF NOT FOUND
    OR v_intent.run_id IS DISTINCT FROM NEW.run_id
    OR v_intent.grant_id IS DISTINCT FROM NEW.grant_id
    OR v_intent.authorized_database_login IS DISTINCT FROM session_user
    OR v_intent.fencing_token IS DISTINCT FROM NEW.fencing_token
    OR v_intent.action_digest IS DISTINCT FROM NEW.action_digest
    OR v_intent.intent_kind <> 'read_only_evidence_request'
    OR v_run.status <> 'leased'
    OR v_run.lease_owner IS DISTINCT FROM session_user
    OR v_run.lease_expires_at <= clock_timestamp()
    OR v_run.fencing_token <> NEW.fencing_token
    OR v_run.action_digest IS DISTINCT FROM NEW.action_digest
    OR v_grant.authorized_database_login IS DISTINCT FROM session_user
    OR v_grant.connector_id <> 'local_evidence_reader'
    OR v_grant.expires_at <= clock_timestamp()
    OR EXISTS (SELECT 1 FROM aegis_authority.orchestration_connector_revocations rev
      WHERE rev.tenant_id=NEW.tenant_id AND rev.grant_id=NEW.grant_id)
    OR v_workflow_status IS DISTINCT FROM 'active'
    OR v_workflow->>'dry_run' IS DISTINCT FROM 'true'
    OR v_workflow->>'execution_enabled' IS DISTINCT FROM 'false'
    OR v_grant.scope->>'access' IS DISTINCT FROM 'read_only'
    OR v_grant.scope->>'external_side_effects' IS DISTINCT FROM 'false'
    OR COALESCE(v_grant.scope->>'resource_prefix','')=''
    OR left(NEW.resource_path,length(v_grant.scope->>'resource_prefix')) <> v_grant.scope->>'resource_prefix'
    OR (right(v_grant.scope->>'resource_prefix',1) <> '/'
        AND length(NEW.resource_path)>length(v_grant.scope->>'resource_prefix')
        AND substring(NEW.resource_path from length(v_grant.scope->>'resource_prefix')+1 for 1) <> '/')
    OR NOT EXISTS (
      SELECT 1
       FROM aegis_authority.orchestration_approval_decisions d
       JOIN aegis_authority.orchestration_approval_requests ar
         ON ar.tenant_id=d.tenant_id AND ar.approval_id=d.approval_id
       JOIN aegis_authority.orchestration_preflight_checks p
         ON p.tenant_id=NEW.tenant_id AND p.run_id=NEW.run_id
      WHERE d.tenant_id=NEW.tenant_id AND d.approval_id=v_run.approval_id
        AND d.decision='approved'
        AND ar.workflow_id=v_run.workflow_id
        AND ar.workflow_version=v_run.workflow_version
        AND ar.step_id=v_run.step_id
        AND p.workflow_id=v_run.workflow_id
        AND p.workflow_version=v_run.workflow_version
        AND p.approval_id=v_run.approval_id
        AND p.step_id=v_run.step_id
        AND p.lease_owner=session_user
        AND p.fencing_token=NEW.fencing_token
        AND p.action_digest=NEW.action_digest
    ) THEN
  RAISE EXCEPTION 'evidence result is not bound to a live, approved, unrevoked read-only authorization'
   USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.validate_orchestration_evidence_result() FROM PUBLIC;
CREATE TRIGGER orchestration_evidence_result_validate
 BEFORE INSERT ON aegis_authority.orchestration_evidence_results
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_orchestration_evidence_result();
CREATE TRIGGER orchestration_evidence_results_append_only
 BEFORE UPDATE OR DELETE ON aegis_authority.orchestration_evidence_results
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_evidence_mutation();
ALTER TABLE aegis_authority.orchestration_evidence_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.orchestration_evidence_results FORCE ROW LEVEL SECURITY;
CREATE POLICY orchestration_evidence_results_tenant_isolation
 ON aegis_authority.orchestration_evidence_results
 USING (tenant_id=aegis_authority.current_tenant_id())
 WITH CHECK (tenant_id=aegis_authority.current_tenant_id());
REVOKE ALL ON aegis_authority.orchestration_evidence_results FROM PUBLIC;
ALTER TABLE aegis_authority.orchestration_evidence_results OWNER TO snarg_tenant_identity_owner;
GRANT USAGE ON SCHEMA aegis_authority TO snarg_tenant_runtime;
GRANT EXECUTE ON FUNCTION aegis_authority.current_tenant_id() TO snarg_tenant_runtime;
GRANT SELECT, INSERT (tenant_id,result_id,intent_id,run_id,grant_id,fencing_token,
 action_digest,resource_path,source_sha256,sanitized_sha256,original_bytes,
 sanitized_bytes,redaction_count,sanitized_payload,idempotency_key)
 ON aegis_authority.orchestration_evidence_results TO snarg_tenant_runtime;
COMMIT;
