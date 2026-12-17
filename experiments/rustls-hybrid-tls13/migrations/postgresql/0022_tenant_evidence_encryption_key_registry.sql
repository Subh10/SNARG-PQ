-- M15 foundation: tenant-scoped external KMS key references and immutable lifecycle events.
-- Key material is never stored in PostgreSQL. This migration does not yet claim
-- that M12 evidence payloads have been encrypted; encrypted payload cutover is a
-- separate gate requiring an application-side envelope-encryption adapter.
BEGIN;

CREATE TABLE aegis_authority.tenant_evidence_encryption_keys (
 tenant_id text NOT NULL,
 key_id uuid NOT NULL,
 key_version integer NOT NULL CHECK (key_version > 0),
 provider text NOT NULL CHECK (provider IN ('aws_kms','azure_key_vault','gcp_cloud_kms','vault_transit','external_kms')),
 key_reference text NOT NULL CHECK (length(key_reference) BETWEEN 1 AND 1024),
 wrapping_algorithm text NOT NULL CHECK (wrapping_algorithm IN ('kms_envelope_v1')),
 state text NOT NULL CHECK (state IN ('active','retiring','disabled')),
 created_by name NOT NULL DEFAULT session_user,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id,key_id,key_version),
 UNIQUE (tenant_id,provider,key_reference,key_version)
);

CREATE UNIQUE INDEX tenant_evidence_one_active_key_per_tenant
 ON aegis_authority.tenant_evidence_encryption_keys(tenant_id)
 WHERE state='active';

CREATE FUNCTION aegis_authority.validate_tenant_evidence_encryption_key()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,aegis_authority AS $$
BEGIN
 IF NOT pg_has_role(session_user,'snarg_evidence_retention_authority','member')
    OR NEW.created_by IS DISTINCT FROM session_user THEN
  RAISE EXCEPTION 'evidence key registration requires authenticated tenant key authority'
   USING ERRCODE='42501';
 END IF;
 IF NEW.state <> 'active' AND NOT EXISTS (
   SELECT 1 FROM aegis_authority.tenant_evidence_encryption_keys k
   WHERE k.tenant_id=NEW.tenant_id AND k.state='active'
 ) THEN
  RAISE EXCEPTION 'a tenant key must be registered active before retirement transitions'
   USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END; $$;
REVOKE ALL ON FUNCTION aegis_authority.validate_tenant_evidence_encryption_key() FROM PUBLIC;
CREATE TRIGGER tenant_evidence_encryption_key_validate
 BEFORE INSERT ON aegis_authority.tenant_evidence_encryption_keys
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_tenant_evidence_encryption_key();

CREATE TABLE aegis_authority.tenant_evidence_encryption_key_events (
 tenant_id text NOT NULL,
 event_id uuid NOT NULL,
 key_id uuid NOT NULL,
 key_version integer NOT NULL,
 event_type text NOT NULL CHECK (event_type IN ('registered','rotation_started','retired','disabled')),
 event_reason text NOT NULL CHECK (length(event_reason) BETWEEN 1 AND 2000),
 actor name NOT NULL DEFAULT session_user,
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id,event_id),
 FOREIGN KEY (tenant_id,key_id,key_version)
  REFERENCES aegis_authority.tenant_evidence_encryption_keys(tenant_id,key_id,key_version)
);

CREATE FUNCTION aegis_authority.validate_tenant_evidence_key_event()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,aegis_authority AS $$
BEGIN
 IF NOT pg_has_role(session_user,'snarg_evidence_retention_authority','member')
    OR NEW.actor IS DISTINCT FROM session_user THEN
  RAISE EXCEPTION 'evidence key lifecycle event requires authenticated key authority'
   USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END; $$;
REVOKE ALL ON FUNCTION aegis_authority.validate_tenant_evidence_key_event() FROM PUBLIC;
CREATE TRIGGER tenant_evidence_key_event_validate
 BEFORE INSERT ON aegis_authority.tenant_evidence_encryption_key_events
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_tenant_evidence_key_event();
CREATE TRIGGER tenant_evidence_key_events_append_only
 BEFORE UPDATE OR DELETE ON aegis_authority.tenant_evidence_encryption_key_events
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_evidence_mutation();

ALTER TABLE aegis_authority.tenant_evidence_encryption_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.tenant_evidence_encryption_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_evidence_encryption_keys_tenant_isolation
 ON aegis_authority.tenant_evidence_encryption_keys
 USING (tenant_id=aegis_authority.current_tenant_id())
 WITH CHECK (tenant_id=aegis_authority.current_tenant_id());
ALTER TABLE aegis_authority.tenant_evidence_encryption_keys OWNER TO snarg_tenant_identity_owner;
REVOKE ALL ON aegis_authority.tenant_evidence_encryption_keys FROM PUBLIC;

ALTER TABLE aegis_authority.tenant_evidence_encryption_key_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.tenant_evidence_encryption_key_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_evidence_encryption_key_events_tenant_isolation
 ON aegis_authority.tenant_evidence_encryption_key_events
 USING (tenant_id=aegis_authority.current_tenant_id())
 WITH CHECK (tenant_id=aegis_authority.current_tenant_id());
ALTER TABLE aegis_authority.tenant_evidence_encryption_key_events OWNER TO snarg_tenant_identity_owner;
REVOKE ALL ON aegis_authority.tenant_evidence_encryption_key_events FROM PUBLIC;

GRANT USAGE ON SCHEMA aegis_authority TO snarg_evidence_retention_authority;
GRANT EXECUTE ON FUNCTION aegis_authority.current_tenant_id() TO snarg_evidence_retention_authority;
GRANT SELECT, INSERT (tenant_id,key_id,key_version,provider,key_reference,wrapping_algorithm,state)
 ON aegis_authority.tenant_evidence_encryption_keys TO snarg_evidence_retention_authority;
GRANT SELECT, INSERT (tenant_id,event_id,key_id,key_version,event_type,event_reason)
 ON aegis_authority.tenant_evidence_encryption_key_events TO snarg_evidence_retention_authority;

-- The tenant runtime may read only its own key-version metadata so the
-- ciphertext receipt trigger can validate active key bindings under forced RLS.
GRANT USAGE ON SCHEMA aegis_authority TO snarg_tenant_runtime;
GRANT EXECUTE ON FUNCTION aegis_authority.current_tenant_id() TO snarg_tenant_runtime;
GRANT SELECT ON aegis_authority.tenant_evidence_encryption_keys TO snarg_tenant_runtime;
COMMIT;
