-- M15 cutover: new evidence receipts are ciphertext-only.
-- Existing M12 rows remain explicitly tagged legacy_plaintext and immutable;
-- this migration does not silently re-encrypt or delete historical payloads.
BEGIN;

ALTER TABLE aegis_authority.orchestration_evidence_results
  ALTER COLUMN sanitized_payload DROP NOT NULL;

ALTER TABLE aegis_authority.orchestration_evidence_results
  DROP CONSTRAINT IF EXISTS orchestration_evidence_results_check;

ALTER TABLE aegis_authority.orchestration_evidence_results
  ADD COLUMN payload_storage text NOT NULL DEFAULT 'legacy_plaintext'
    CHECK (payload_storage IN ('legacy_plaintext','envelope_v1')),
  ADD COLUMN ciphertext bytea,
  ADD COLUMN ciphertext_sha256 bytea,
  ADD COLUMN nonce bytea,
  ADD COLUMN wrapped_dek bytea,
  ADD COLUMN encryption_key_id uuid,
  ADD COLUMN encryption_key_version integer;

ALTER TABLE aegis_authority.orchestration_evidence_results
  ALTER COLUMN payload_storage SET DEFAULT 'envelope_v1';

ALTER TABLE aegis_authority.orchestration_evidence_results
  ADD CONSTRAINT orchestration_evidence_payload_storage_shape CHECK (
    (payload_storage='legacy_plaintext'
      AND sanitized_payload IS NOT NULL
      AND ciphertext IS NULL AND ciphertext_sha256 IS NULL
      AND nonce IS NULL AND wrapped_dek IS NULL
      AND encryption_key_id IS NULL AND encryption_key_version IS NULL)
    OR
    (payload_storage='envelope_v1'
      AND sanitized_payload IS NULL
      AND ciphertext IS NOT NULL
      AND octet_length(ciphertext) BETWEEN 16 AND 262160
      AND ciphertext_sha256 IS NOT NULL AND octet_length(ciphertext_sha256)=32
      AND nonce IS NOT NULL AND octet_length(nonce)=12
      AND wrapped_dek IS NOT NULL AND octet_length(wrapped_dek) BETWEEN 1 AND 8192
      AND encryption_key_id IS NOT NULL AND encryption_key_version > 0
      AND octet_length(ciphertext)=sanitized_bytes+16)
  );

ALTER TABLE aegis_authority.orchestration_evidence_results
  ADD CONSTRAINT orchestration_evidence_encryption_key_fk
  FOREIGN KEY (tenant_id,encryption_key_id,encryption_key_version)
  REFERENCES aegis_authority.tenant_evidence_encryption_keys(tenant_id,key_id,key_version);

CREATE OR REPLACE FUNCTION aegis_authority.validate_orchestration_evidence_result()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,aegis_authority
AS $$
DECLARE
 v_intent aegis_authority.orchestration_dispatch_intents%ROWTYPE;
 v_run aegis_authority.orchestration_run_requests%ROWTYPE;
 v_grant aegis_authority.orchestration_connector_grants%ROWTYPE;
 v_workflow jsonb;
 v_workflow_status text;
 v_key_state text;
BEGIN
 IF NEW.recorded_by <> session_user
    OR NEW.sanitized_bytes NOT BETWEEN 0 AND 262144
    OR NEW.original_bytes NOT BETWEEN 0 AND 262144 THEN
  RAISE EXCEPTION 'evidence result requires authenticated writer and bounded evidence metadata'
   USING ERRCODE='42501';
 END IF;

 -- Historical plaintext rows are retained for explicit migration/re-encryption,
 -- but no new plaintext evidence receipt is accepted after this cutover.
 IF NEW.payload_storage IS DISTINCT FROM 'envelope_v1'
    OR NEW.sanitized_payload IS NOT NULL
    OR NEW.ciphertext IS NULL
    OR octet_length(NEW.ciphertext) NOT BETWEEN 16 AND 262160
    OR NEW.ciphertext_sha256 IS NULL
    OR public.digest(NEW.ciphertext,'sha256') IS DISTINCT FROM NEW.ciphertext_sha256
    OR NEW.nonce IS NULL OR octet_length(NEW.nonce) <> 12
    OR NEW.wrapped_dek IS NULL OR octet_length(NEW.wrapped_dek) NOT BETWEEN 1 AND 8192
    OR NEW.encryption_key_id IS NULL OR NEW.encryption_key_version IS NULL
    OR octet_length(NEW.ciphertext) <> NEW.sanitized_bytes + 16 THEN
  RAISE EXCEPTION 'new evidence receipts require bounded ciphertext-only envelope storage'
   USING ERRCODE='42501';
 END IF;

 SELECT state INTO v_key_state
   FROM aegis_authority.tenant_evidence_encryption_keys
  WHERE tenant_id=NEW.tenant_id
    AND key_id=NEW.encryption_key_id
    AND key_version=NEW.encryption_key_version;
 IF v_key_state IS DISTINCT FROM 'active' THEN
  RAISE EXCEPTION 'evidence encryption key version is not active for this tenant'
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

COMMENT ON COLUMN aegis_authority.orchestration_evidence_results.payload_storage IS
 'legacy_plaintext marks immutable historical M12 rows; new rows must use envelope_v1.';
COMMENT ON COLUMN aegis_authority.orchestration_evidence_results.ciphertext IS
 'AES-256-GCM ciphertext only; authentication tag is appended by the AEAD implementation.';

-- M12 granted INSERT at column scope. Explicitly extend only the encrypted
-- envelope columns; plaintext writes remain trigger-rejected after cutover.
GRANT INSERT (payload_storage,ciphertext,ciphertext_sha256,nonce,wrapped_dek,
              encryption_key_id,encryption_key_version)
 ON aegis_authority.orchestration_evidence_results TO snarg_tenant_runtime;
COMMIT;
