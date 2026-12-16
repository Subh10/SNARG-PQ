#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"

# Migration 0017's contract creates and leases this exact run as tenant A's worker.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_preflight_checks
 (tenant_id,check_id,run_id,workflow_id,workflow_version,approval_id,step_id,
  lease_owner,fencing_token,action_digest)
VALUES
 ('tenant-a','00000000-0000-4000-8000-000000000801',
  '00000000-0000-4000-8000-000000000701','workflow-a','1.0.0',
  '00000000-0000-4000-8000-000000000602','step-review',
  'snarg_test_tenant_a_worker',1,decode(repeat('ab',32),'hex'));
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# A stale token must not produce preflight evidence.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
 SET ROLE snarg_tenant_runtime;
 INSERT INTO aegis_authority.orchestration_preflight_checks
 (tenant_id,check_id,run_id,workflow_id,workflow_version,approval_id,step_id,
  lease_owner,fencing_token,action_digest)
 VALUES ('tenant-a','00000000-0000-4000-8000-000000000802',
 '00000000-0000-4000-8000-000000000701','workflow-a','1.0.0',
 '00000000-0000-4000-8000-000000000602','step-review',
 'snarg_test_tenant_a_worker',2,decode(repeat('ab',32),'hex'));
"; then
 echo "ERROR: stale fencing token passed preflight" >&2
 exit 1
fi

# A mismatched proposal digest must fail closed.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
 SET ROLE snarg_tenant_runtime;
 INSERT INTO aegis_authority.orchestration_preflight_checks
 (tenant_id,check_id,run_id,workflow_id,workflow_version,approval_id,step_id,
  lease_owner,fencing_token,action_digest)
 VALUES ('tenant-a','00000000-0000-4000-8000-000000000803',
 '00000000-0000-4000-8000-000000000701','workflow-a','1.0.0',
 '00000000-0000-4000-8000-000000000602','step-review',
 'snarg_test_tenant_a_worker',1,decode(repeat('cd',32),'hex'));
"; then
 echo "ERROR: mismatched proposal digest passed preflight" >&2
 exit 1
fi

# Tenant B cannot see tenant A's preflight evidence, even with GUC spoofing.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '0'
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_tenant_runtime;
SET snarg.tenant_id='tenant-a';
SELECT count(*) FROM aegis_authority.orchestration_preflight_checks;
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Evidence is append-only.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
 SET ROLE snarg_tenant_runtime;
 DELETE FROM aegis_authority.orchestration_preflight_checks
 WHERE check_id='00000000-0000-4000-8000-000000000801';
"; then
 echo "ERROR: preflight evidence deletion succeeded" >&2
 exit 1
fi

echo "Trusted pre-execution revalidation preflight contract passed."
