#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"

# Dedicated operator identity: never the worker and never the shared runtime role.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
DO $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='snarg_test_connector_authority') THEN
  CREATE ROLE snarg_test_connector_authority LOGIN PASSWORD 'snarg_test_authority_only';
 END IF;
END;
$$;
GRANT snarg_connector_authority TO snarg_test_connector_authority;
INSERT INTO aegis_authority.tenant_database_role_map(database_role,tenant_id,enabled)
VALUES ('snarg_test_connector_authority','tenant-a',true)
ON CONFLICT (database_role) DO UPDATE SET tenant_id=EXCLUDED.tenant_id,enabled=true;
SQL

# The separate operator grants one short-lived, tenant-scoped, read-only connector capability.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_connector_authority;
INSERT INTO aegis_authority.orchestration_connector_grants
 (tenant_id,grant_id,workflow_id,workflow_version,step_id,connector_id,
  authorized_database_login,scope,expires_at)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000901',
 'workflow-a','1.0.0','step-review','local_evidence_reader',
 'snarg_test_tenant_a_worker',
 '{"access":"read_only","external_side_effects":false,"resource_prefix":"artifact:123/"}',
 clock_timestamp()+interval '1 hour');
RESET SESSION AUTHORIZATION;
SQL

# The current worker may record an idempotent intent only with exact live lease,
# current preflight evidence, approved workflow binding and unrevoked connector grant.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_dispatch_intents
 (tenant_id,intent_id,run_id,grant_id,workflow_id,workflow_version,step_id,
  connector_id,authorized_database_login,fencing_token,action_digest,idempotency_key)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000902',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000901',
 'workflow-a','1.0.0','step-review','local_evidence_reader',
 'snarg_test_tenant_a_worker',1,decode(repeat('ab',32),'hex'),
 'tenant-a:run-701:step-review:read-only-evidence');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Exercise the actual Rust adapter against the live tenant LOGIN before revocation.
SNARG_EXPECT_READ_AUTH=allow cargo test \
  --manifest-path experiments/rustls-hybrid-tls13/Cargo.toml \
  postgres_read_authorization::tests::live_postgres_authorization_tracks_connector_grant_revocation \
  -- --exact --ignored --nocapture

# Persist and validate a positive evidence receipt before this fixture revokes its grant.
bash experiments/rustls-hybrid-tls13/tests/postgresql_guarded_evidence_result_contract.sh
cargo test --manifest-path experiments/rustls-hybrid-tls13/Cargo.toml \
  postgres_evidence_results::tests::persists_and_retrieves_sanitized_evidence_for_authorized_run \
  -- --exact --ignored --nocapture
# Switch new receipt writes to ciphertext-only after the legacy M12 contract
# has exercised its historical plaintext fixture.
bash experiments/rustls-hybrid-tls13/tests/postgresql_encrypted_evidence_storage_contract.sh

# Duplicate idempotency key must fail closed.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
 SET ROLE snarg_tenant_runtime;
 INSERT INTO aegis_authority.orchestration_dispatch_intents
 (tenant_id,intent_id,run_id,grant_id,workflow_id,workflow_version,step_id,
  connector_id,authorized_database_login,fencing_token,action_digest,idempotency_key)
 VALUES ('tenant-a','00000000-0000-4000-8000-000000000903',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000901',
 'workflow-a','1.0.0','step-review','local_evidence_reader',
 'snarg_test_tenant_a_worker',1,decode(repeat('ab',32),'hex'),
 'tenant-a:run-701:step-review:read-only-evidence');
"; then
 echo "ERROR: duplicate dispatch idempotency key was accepted" >&2
 exit 1
fi

# The separate operator revokes the grant. A new intent using it must fail.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_connector_authority;
INSERT INTO aegis_authority.orchestration_connector_revocations
 (tenant_id,revocation_id,grant_id,revocation_reason)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000904',
 '00000000-0000-4000-8000-000000000901','contract test revocation');
RESET SESSION AUTHORIZATION;
SQL

# A receipt cannot be persisted after the operator revokes its grant.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_evidence_results
 (tenant_id,result_id,intent_id,run_id,grant_id,fencing_token,action_digest,
  resource_path,source_sha256,sanitized_sha256,original_bytes,sanitized_bytes,
  redaction_count,sanitized_payload,idempotency_key,payload_storage,ciphertext,
  ciphertext_sha256,nonce,wrapped_dek,encryption_key_id,encryption_key_version)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000a31',
 '00000000-0000-4000-8000-000000000902',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000901',1,
 decode(repeat('ab',32),'hex'),'artifact:123/evidence.txt',
 decode(repeat('cd',32),'hex'),decode(repeat('ef',32),'hex'),
 16,16,0,NULL,'tenant-a:revoked-evidence-result','envelope_v1',
 decode(repeat('ab',32),'hex'),public.digest(decode(repeat('ab',32),'hex'),'sha256'),
 decode(repeat('11',12),'hex'),decode(repeat('22',32),'hex'),
 '00000000-0000-4000-8000-000000000c11',1);
SQL
then
 echo "ERROR: evidence receipt was accepted after grant revocation" >&2
 exit 1
fi

# The Rust adapter must deny the same read immediately after the grant is revoked.
SNARG_EXPECT_READ_AUTH=deny cargo test \
  --manifest-path experiments/rustls-hybrid-tls13/Cargo.toml \
  postgres_read_authorization::tests::live_postgres_authorization_tracks_connector_grant_revocation \
  -- --exact --ignored --nocapture

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
 SET ROLE snarg_tenant_runtime;
 INSERT INTO aegis_authority.orchestration_dispatch_intents
 (tenant_id,intent_id,run_id,grant_id,workflow_id,workflow_version,step_id,
  connector_id,authorized_database_login,fencing_token,action_digest,idempotency_key)
 VALUES ('tenant-a','00000000-0000-4000-8000-000000000905',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000901',
 'workflow-a','1.0.0','step-review','local_evidence_reader',
 'snarg_test_tenant_a_worker',1,decode(repeat('ab',32),'hex'),
 'tenant-a:run-701:step-review:after-revocation');
"; then
 echo "ERROR: revoked connector grant was accepted" >&2
 exit 1
fi

# Tenant B cannot see tenant A grants, revocations or dispatch intents, even with GUC spoofing.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '0|0|0'
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_tenant_runtime;
SET snarg.tenant_id='tenant-a';
SELECT (SELECT count(*) FROM aegis_authority.orchestration_connector_grants),
       (SELECT count(*) FROM aegis_authority.orchestration_connector_revocations),
       (SELECT count(*) FROM aegis_authority.orchestration_dispatch_intents);
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Dispatch intent is append-only.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
 SET ROLE snarg_tenant_runtime;
 DELETE FROM aegis_authority.orchestration_dispatch_intents
 WHERE intent_id='00000000-0000-4000-8000-000000000902';
"; then
 echo "ERROR: dispatch intent deletion succeeded" >&2
 exit 1
fi


# Create a fresh grant and intent so the lease-expiry assertion is independent
# of the earlier grant-revocation test.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_connector_authority;
INSERT INTO aegis_authority.orchestration_connector_grants
 (tenant_id,grant_id,workflow_id,workflow_version,step_id,connector_id,
  authorized_database_login,scope,expires_at)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000906',
 'workflow-a','1.0.0','step-review','local_evidence_reader',
 'snarg_test_tenant_a_worker',
 '{"access":"read_only","external_side_effects":false,"resource_prefix":"artifact:123/"}',
 clock_timestamp()+interval '1 hour');
RESET SESSION AUTHORIZATION;
SQL
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_dispatch_intents
 (tenant_id,intent_id,run_id,grant_id,workflow_id,workflow_version,step_id,
  connector_id,authorized_database_login,fencing_token,action_digest,idempotency_key)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000907',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000906',
 'workflow-a','1.0.0','step-review','local_evidence_reader',
 'snarg_test_tenant_a_worker',1,decode(repeat('ab',32),'hex'),
 'tenant-a:run-701:step-review:lease-expiry-test');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Expired worker leases must independently reject evidence receipts. Only the
# run-queue transition trigger and RLS are bypassed only while preparing this disposable fixture.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
-- The disposable CI database administrator owns this run-queue table.
ALTER TABLE aegis_authority.orchestration_run_requests DISABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.orchestration_run_requests
 DISABLE TRIGGER orchestration_run_request_guard;
UPDATE aegis_authority.orchestration_run_requests
 SET lease_expires_at=clock_timestamp()-interval '1 second'
 WHERE tenant_id='tenant-a'
   AND run_id='00000000-0000-4000-8000-000000000701';
ALTER TABLE aegis_authority.orchestration_run_requests
 ENABLE TRIGGER orchestration_run_request_guard;
ALTER TABLE aegis_authority.orchestration_run_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.orchestration_run_requests FORCE ROW LEVEL SECURITY;
COMMIT;
SQL
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_evidence_results
 (tenant_id,result_id,intent_id,run_id,grant_id,fencing_token,action_digest,
  resource_path,source_sha256,sanitized_sha256,original_bytes,sanitized_bytes,
  redaction_count,sanitized_payload,idempotency_key,payload_storage,ciphertext,
  ciphertext_sha256,nonce,wrapped_dek,encryption_key_id,encryption_key_version)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000a42',
 '00000000-0000-4000-8000-000000000907',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000906',1,
 decode(repeat('ab',32),'hex'),'artifact:123/evidence.txt',
 decode(repeat('cd',32),'hex'),decode(repeat('ef',32),'hex'),
 13,13,0,NULL,'tenant-a:expired-lease-result','envelope_v1',
 decode(repeat('ab',29),'hex'),public.digest(decode(repeat('ab',29),'hex'),'sha256'),
 decode(repeat('11',12),'hex'),decode(repeat('22',32),'hex'),
 '00000000-0000-4000-8000-000000000c11',1);
SQL
then
 echo "ERROR: evidence receipt was accepted with an expired worker lease" >&2
 exit 1
fi

echo "Trusted read-only connector authorization and dispatch-intent contract passed."
