-- M17: explicitly register OpenBao Transit references and resolve them
-- only from the authenticated PostgreSQL tenant identity.
BEGIN;

ALTER TABLE aegis_authority.tenant_evidence_encryption_keys
  DROP CONSTRAINT tenant_evidence_encryption_keys_provider_check;
ALTER TABLE aegis_authority.tenant_evidence_encryption_keys
  ADD CONSTRAINT tenant_evidence_encryption_keys_provider_check
  CHECK (provider IN (
    'aws_kms','azure_key_vault','gcp_cloud_kms',
    'vault_transit','openbao_transit','external_kms'
  ));

COMMENT ON COLUMN aegis_authority.tenant_evidence_encryption_keys.key_reference IS
  'Provider-specific non-secret key reference. For OpenBao use openbao-transit://<mount>/<key-name>; never store endpoint credentials or tokens.';

COMMIT;
