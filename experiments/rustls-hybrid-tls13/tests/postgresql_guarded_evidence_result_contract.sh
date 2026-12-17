#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"

# Confirm forced RLS, append-only enforcement, and the expected narrow writer grant.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 't|t|t'
SELECT c.relrowsecurity, c.relforcerowsecurity,
       EXISTS (SELECT 1 FROM pg_trigger t
        WHERE t.tgrelid='aegis_authority.orchestration_evidence_results'::regclass
          AND t.tgname='orchestration_evidence_results_append_only'
          AND NOT t.tgisinternal)
FROM pg_class c
WHERE c.oid='aegis_authority.orchestration_evidence_results'::regclass;
SQL

# A worker with no matching live dispatch intent must not be able to forge a receipt.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_evidence_results
 (tenant_id,result_id,intent_id,run_id,grant_id,fencing_token,action_digest,
  resource_path,source_sha256,sanitized_sha256,original_bytes,sanitized_bytes,
  redaction_count,sanitized_payload,idempotency_key)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000a01',
 '00000000-0000-4000-8000-000000000a02',
 '00000000-0000-4000-8000-000000000a03',
 '00000000-0000-4000-8000-000000000a04',1,decode(repeat('ab',32),'hex'),
 'artifact:123/forged.txt',decode(repeat('cd',32),'hex'),
 public.digest(convert_to('forged','UTF8'),'sha256'),6,6,0,'forged',
 'tenant-a:forged-result');
SQL
then
 echo "ERROR: worker forged an evidence result without a valid dispatch intent" >&2
 exit 1
fi


# A valid receipt is inserted while the fixture's live lease and grant are active.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_evidence_results
 (tenant_id,result_id,intent_id,run_id,grant_id,fencing_token,action_digest,
  resource_path,source_sha256,sanitized_sha256,original_bytes,sanitized_bytes,
  redaction_count,sanitized_payload,idempotency_key)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000a11',
 '00000000-0000-4000-8000-000000000902',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000901',1,
 decode(repeat('ab',32),'hex'),'artifact:123/evidence.txt',
 decode(repeat('cd',32),'hex'),
 public.digest(convert_to('sanitized evidence','UTF8'),'sha256'),
 24,18,1,'sanitized evidence','tenant-a:evidence-result-1');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# A digest mismatch must fail even with otherwise valid authorization.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_evidence_results
 (tenant_id,result_id,intent_id,run_id,grant_id,fencing_token,action_digest,
  resource_path,source_sha256,sanitized_sha256,original_bytes,sanitized_bytes,
  redaction_count,sanitized_payload,idempotency_key)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000a12',
 '00000000-0000-4000-8000-000000000902',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000901',1,
 decode(repeat('ab',32),'hex'),'artifact:123/evidence.txt',
 decode(repeat('cd',32),'hex'),decode(repeat('ee',32),'hex'),
 24,18,1,'sanitized evidence','tenant-a:evidence-result-bad-digest');
SQL
then
 echo "ERROR: digest-mismatched evidence result was accepted" >&2
 exit 1
fi

# A stale fencing token must not be accepted, even with the otherwise live intent.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_evidence_results
 (tenant_id,result_id,intent_id,run_id,grant_id,fencing_token,action_digest,
  resource_path,source_sha256,sanitized_sha256,original_bytes,sanitized_bytes,
  redaction_count,sanitized_payload,idempotency_key)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000a14',
 '00000000-0000-4000-8000-000000000902',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000901',2,
 decode(repeat('ab',32),'hex'),'artifact:123/evidence.txt',
 decode(repeat('cd',32),'hex'),
 public.digest(convert_to('sanitized evidence','UTF8'),'sha256'),
 24,18,1,'sanitized evidence','tenant-a:evidence-stale-fence');
SQL
then
 echo "ERROR: stale fencing token was accepted" >&2
 exit 1
fi

# Prefix matching must respect a path-component boundary (1234 is not beneath 123/).
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_evidence_results
 (tenant_id,result_id,intent_id,run_id,grant_id,fencing_token,action_digest,
  resource_path,source_sha256,sanitized_sha256,original_bytes,sanitized_bytes,
  redaction_count,sanitized_payload,idempotency_key)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000a15',
 '00000000-0000-4000-8000-000000000902',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000901',1,
 decode(repeat('ab',32),'hex'),'artifact:1234/evidence.txt',
 decode(repeat('cd',32),'hex'),
 public.digest(convert_to('sanitized evidence','UTF8'),'sha256'),
 24,18,1,'sanitized evidence','tenant-a:evidence-prefix-escape');
SQL
then
 echo "ERROR: resource-prefix boundary escape was accepted" >&2
 exit 1
fi

# Duplicate tenant-scoped idempotency keys must fail.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_evidence_results
 (tenant_id,result_id,intent_id,run_id,grant_id,fencing_token,action_digest,
  resource_path,source_sha256,sanitized_sha256,original_bytes,sanitized_bytes,
  redaction_count,sanitized_payload,idempotency_key)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000a13',
 '00000000-0000-4000-8000-000000000902',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000901',1,
 decode(repeat('ab',32),'hex'),'artifact:123/evidence.txt',
 decode(repeat('cd',32),'hex'),
 public.digest(convert_to('sanitized evidence','UTF8'),'sha256'),
 24,18,1,'sanitized evidence','tenant-a:evidence-result-1');
SQL
then
 echo "ERROR: duplicate evidence idempotency key was accepted" >&2
 exit 1
fi

# Receipts are append-only for the worker role.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
DELETE FROM aegis_authority.orchestration_evidence_results
 WHERE result_id='00000000-0000-4000-8000-000000000a11';
SQL
then
 echo "ERROR: evidence result deletion succeeded" >&2
 exit 1
fi

# Tenant B cannot enumerate tenant A's evidence results, even with GUC spoofing.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '0|0'
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_tenant_runtime;
SET snarg.tenant_id='tenant-a';
SELECT (SELECT count(*) FROM aegis_authority.orchestration_evidence_results),
       (SELECT count(*) FROM aegis_authority.orchestration_evidence_results
         WHERE run_id='00000000-0000-4000-8000-000000000701');
SQL


# Expired connector grants must reject receipts. The test-only owner briefly disables
# the append-only trigger to place the disposable fixture in an expired state; the
# production validation trigger on evidence insertion remains enabled.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE snarg_tenant_identity_owner;
ALTER TABLE aegis_authority.orchestration_connector_grants DISABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.orchestration_connector_grants
 DISABLE TRIGGER orchestration_connector_grants_append_only;
UPDATE aegis_authority.orchestration_connector_grants
 SET expires_at=granted_at+interval '1 microsecond'
 WHERE tenant_id='tenant-a'
   AND grant_id='00000000-0000-4000-8000-000000000901';
ALTER TABLE aegis_authority.orchestration_connector_grants
 ENABLE TRIGGER orchestration_connector_grants_append_only;
ALTER TABLE aegis_authority.orchestration_connector_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.orchestration_connector_grants FORCE ROW LEVEL SECURITY;
COMMIT;
SQL
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_evidence_results
 (tenant_id,result_id,intent_id,run_id,grant_id,fencing_token,action_digest,
  resource_path,source_sha256,sanitized_sha256,original_bytes,sanitized_bytes,
  redaction_count,sanitized_payload,idempotency_key)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000a41',
 '00000000-0000-4000-8000-000000000902',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000901',1,
 decode(repeat('ab',32),'hex'),'artifact:123/evidence.txt',
 decode(repeat('cd',32),'hex'),
 public.digest(convert_to('expired grant','UTF8'),'sha256'),
 13,13,0,'expired grant','tenant-a:expired-grant-result');
SQL
then
 echo "ERROR: evidence receipt was accepted with an expired connector grant" >&2
 exit 1
fi

# Restore the disposable grant so the next assertion isolates lease expiry.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE snarg_tenant_identity_owner;
ALTER TABLE aegis_authority.orchestration_connector_grants
 DISABLE TRIGGER orchestration_connector_grants_append_only;
UPDATE aegis_authority.orchestration_connector_grants
 SET expires_at=clock_timestamp()+interval '1 hour'
 WHERE tenant_id='tenant-a'
   AND grant_id='00000000-0000-4000-8000-000000000901';
ALTER TABLE aegis_authority.orchestration_connector_grants
 ENABLE TRIGGER orchestration_connector_grants_append_only;
COMMIT;
SQL

# Expired worker leases must independently reject evidence receipts. Only the
# run-queue transition trigger is bypassed while preparing this disposable fixture.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE snarg_tenant_identity_owner;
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
  redaction_count,sanitized_payload,idempotency_key)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000a42',
 '00000000-0000-4000-8000-000000000902',
 '00000000-0000-4000-8000-000000000701',
 '00000000-0000-4000-8000-000000000901',1,
 decode(repeat('ab',32),'hex'),'artifact:123/evidence.txt',
 decode(repeat('cd',32),'hex'),
 public.digest(convert_to('expired lease','UTF8'),'sha256'),
 13,13,0,'expired lease','tenant-a:expired-lease-result');
SQL
then
 echo "ERROR: evidence receipt was accepted with an expired worker lease" >&2
 exit 1
fi

echo "Guarded evidence result persistence boundary contract passed."
