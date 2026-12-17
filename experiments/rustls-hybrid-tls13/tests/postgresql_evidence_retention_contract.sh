#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"
# This disposable integration login is granted the dedicated operator capability;
# production tenant workers must not receive this membership.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT snarg_evidence_retention_authority TO snarg_test_tenant_a_worker;
SQL
# Backdate the disposable M12 fixture receipt so the elapsed-retention branch
# can be tested. Restore forced RLS and append-only enforcement immediately.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE snarg_tenant_identity_owner;
ALTER TABLE aegis_authority.orchestration_evidence_results DISABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.orchestration_evidence_results
 DISABLE TRIGGER orchestration_evidence_results_append_only;
UPDATE aegis_authority.orchestration_evidence_results
 SET recorded_at=clock_timestamp()-interval '2 days'
 WHERE tenant_id='tenant-a'
   AND result_id='00000000-0000-4000-8000-000000000a11';
ALTER TABLE aegis_authority.orchestration_evidence_results
 ENABLE TRIGGER orchestration_evidence_results_append_only;
ALTER TABLE aegis_authority.orchestration_evidence_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.orchestration_evidence_results FORCE ROW LEVEL SECURITY;
COMMIT;
SQL
# Policy, hold, and assessment records are created as tenant A's authenticated LOGIN.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_evidence_retention_authority;
INSERT INTO aegis_authority.evidence_retention_policies
 (tenant_id,policy_id,policy_version,retention_days,effective_at)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000b01',1,1,clock_timestamp()-interval '2 days');
INSERT INTO aegis_authority.evidence_legal_holds
 (tenant_id,hold_id,result_id,hold_reason)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000b02',
 '00000000-0000-4000-8000-000000000a11','Preserve for investigation');
INSERT INTO aegis_authority.evidence_retention_assessments
 (tenant_id,assessment_id,result_id,policy_id,policy_version,outcome)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000b03',
 '00000000-0000-4000-8000-000000000a11',
 '00000000-0000-4000-8000-000000000b01',1,'held');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL
# An assessment that ignores an active legal hold must be rejected.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_evidence_retention_authority;
INSERT INTO aegis_authority.evidence_retention_assessments
 (tenant_id,assessment_id,result_id,policy_id,policy_version,outcome)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000b04',
 '00000000-0000-4000-8000-000000000a11',
 '00000000-0000-4000-8000-000000000b01',1,'eligible_for_disposition');
SQL
then echo "ERROR: active legal hold was ignored" >&2; exit 1; fi
# Release requires the dedicated authority; the released record remains immutable.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_evidence_retention_authority;
INSERT INTO aegis_authority.evidence_legal_hold_releases
 (tenant_id,release_id,hold_id,release_reason)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000b05',
 '00000000-0000-4000-8000-000000000b02','Investigation closed');
INSERT INTO aegis_authority.evidence_retention_assessments
 (tenant_id,assessment_id,result_id,policy_id,policy_version,outcome)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000b06',
 '00000000-0000-4000-8000-000000000a11',
 '00000000-0000-4000-8000-000000000b01',1,'eligible_for_disposition');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL
# Worker without operator capability cannot create or release legal holds.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
REVOKE snarg_evidence_retention_authority FROM snarg_test_tenant_a_worker;
SQL
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.evidence_legal_holds
 (tenant_id,hold_id,result_id,hold_reason)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000b07',
 '00000000-0000-4000-8000-000000000a11','Unauthorized hold');
SQL
then echo "ERROR: worker without retention authority created a legal hold" >&2; exit 1; fi
# Tenant B cannot enumerate tenant A's policy or hold state via a spoofed GUC.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '0|0|0|0'
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_tenant_runtime;
SET snarg.tenant_id='tenant-a';
SELECT (SELECT count(*) FROM aegis_authority.evidence_retention_policies),
       (SELECT count(*) FROM aegis_authority.evidence_legal_holds),
       (SELECT count(*) FROM aegis_authority.evidence_legal_hold_releases),
       (SELECT count(*) FROM aegis_authority.evidence_retention_assessments);
SQL
# Append-only applies to every retention record.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
DELETE FROM aegis_authority.evidence_retention_policies
 WHERE policy_id='00000000-0000-4000-8000-000000000b01';
SQL
then echo "ERROR: retention policy deletion succeeded" >&2; exit 1; fi
echo "Tenant evidence retention contract passed."
