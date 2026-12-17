#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"

# This migration runs only after the M12 plaintext compatibility tests have
# completed. Historical rows remain tagged legacy_plaintext; all new writes
# are forced through the envelope_v1 branch.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 \
  --file experiments/rustls-hybrid-tls13/migrations/postgresql/0023_encrypted_evidence_payload_storage.sql

# Register a disposable external-KMS key reference under the dedicated tenant
# key authority. The test never stores a real key or calls a cloud KMS.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT snarg_evidence_retention_authority TO snarg_test_tenant_a_worker;
SQL
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_evidence_retention_authority;
INSERT INTO aegis_authority.tenant_evidence_encryption_keys
 (tenant_id,key_id,key_version,provider,key_reference,wrapping_algorithm,state)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000c01',1,
 'external_kms','kms://tenant-a/evidence/test-key','kms_envelope_v1','active');
INSERT INTO aegis_authority.tenant_evidence_encryption_key_events
 (tenant_id,event_id,key_id,key_version,event_type,event_reason)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000c02',
 '00000000-0000-4000-8000-000000000c01',1,'registered','M15 encrypted storage contract fixture');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Insert an authenticated, bounded ciphertext receipt while the M12 fixture's
# approved run, lease, preflight, and read-only grant are still live.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_evidence_results
 (tenant_id,result_id,intent_id,run_id,grant_id,fencing_token,action_digest,
  resource_path,source_sha256,sanitized_sha256,original_bytes,sanitized_bytes,
  redaction_count,sanitized_payload,idempotency_key,payload_storage,ciphertext,
  ciphertext_sha256,nonce,wrapped_dek,encryption_key_id,encryption_key_version)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000a50',
 '00000000-0000-4000-8000-000000000902',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000901',1,
 decode(repeat('ab',32),'hex'),'artifact:123/evidence.txt',
 decode(repeat('cd',32),'hex'),decode(repeat('ef',32),'hex'),
 5,5,0,NULL,'tenant-a:encrypted-evidence-result','envelope_v1',
 decode(repeat('ab',21),'hex'),
 public.digest(decode(repeat('ab',21),'hex'),'sha256'),
 decode(repeat('11',12),'hex'),decode(repeat('22',32),'hex'),
 '00000000-0000-4000-8000-000000000c01',1);
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Confirm the database holds ciphertext and no plaintext payload for the new row.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'envelope_v1|true|21|32'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
SELECT payload_storage,(sanitized_payload IS NULL),octet_length(ciphertext),
       octet_length(wrapped_dek)
FROM aegis_authority.orchestration_evidence_results
WHERE result_id='00000000-0000-4000-8000-000000000a50';
SQL

# New plaintext-only receipts must be rejected after the M15 cutover.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_evidence_results
 (tenant_id,result_id,intent_id,run_id,grant_id,fencing_token,action_digest,
  resource_path,source_sha256,sanitized_sha256,original_bytes,sanitized_bytes,
  redaction_count,sanitized_payload,idempotency_key)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000a51',
 '00000000-0000-4000-8000-000000000902',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000901',1,
 decode(repeat('ab',32),'hex'),'artifact:123/evidence.txt',
 decode(repeat('cd',32),'hex'),
 public.digest(convert_to('plaintext forbidden','UTF8'),'sha256'),
 18,18,0,'plaintext forbidden','tenant-a:plaintext-forbidden');
SQL
then
 echo "ERROR: new plaintext evidence receipt was accepted after M15 cutover" >&2
 exit 1
fi

echo "Ciphertext-only tenant evidence storage contract passed."
