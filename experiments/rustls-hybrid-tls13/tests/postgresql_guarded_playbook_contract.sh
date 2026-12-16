#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"

# Provision a second authenticated login for tenant A so the positive
# two-person approval path is exercised without weakening tenant isolation.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
DO $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'snarg_test_tenant_a_approver') THEN
  CREATE ROLE snarg_test_tenant_a_approver LOGIN PASSWORD 'snarg_test_approver_only';
 END IF;
END;
$$;
-- Match the production tenant-login contract: each tenant login may assume
-- the shared NOLOGIN runtime role while session_user remains the login.
GRANT snarg_tenant_runtime TO snarg_test_tenant_a_approver;
INSERT INTO aegis_authority.tenant_database_role_map (database_role, tenant_id, enabled)
VALUES ('snarg_test_tenant_a_approver', 'tenant-a', true)
ON CONFLICT (database_role) DO UPDATE SET tenant_id = EXCLUDED.tenant_id, enabled = true;
SQL

# A tenant runtime login cannot bypass the draft-first lifecycle on INSERT.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime; INSERT INTO aegis_authority.playbook_definitions (tenant_id,playbook_id,playbook_key,version,title,status,definition) VALUES ('tenant-a','00000000-0000-4000-8000-000000000410','bypass-draft',1,'Must remain draft','active','{\"trigger\":{},\"proposed_actions\":[{\"kind\":\"review\"}]}');"; then
 echo "ERROR: playbook version was inserted as active without draft review" >&2
 exit 1
fi

# Tenant A creates a versioned playbook and immutable run request.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.playbook_definitions
 (tenant_id,playbook_id,playbook_key,version,title,status,definition)
VALUES
 ('tenant-a','00000000-0000-4000-8000-000000000401','isolate-suspicious-agent',1,
  'Propose suspicious agent isolation','draft',
  '{"trigger":{"event_type":"agent.invocation.failed"},"proposed_actions":[{"kind":"request_credential_review"}]}');
UPDATE aegis_authority.playbook_definitions SET status='active'
 WHERE playbook_id='00000000-0000-4000-8000-000000000401';
INSERT INTO aegis_authority.playbook_run_requests
 (tenant_id,run_id,playbook_id,case_id,request_reason,proposed_actions,evidence_digest)
VALUES
 ('tenant-a','00000000-0000-4000-8000-000000000402',
  '00000000-0000-4000-8000-000000000401',
  '00000000-0000-4000-8000-000000000303',
  'Analyst requested a review of suspicious agent activity',
  '[ {"kind":"request_credential_review"} ]',
  decode(repeat('42',32),'hex'));
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# A caller cannot replace the action proposal declared by the active version.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime; INSERT INTO aegis_authority.playbook_run_requests (tenant_id,run_id,playbook_id,request_reason,proposed_actions,evidence_digest) VALUES ('tenant-a','00000000-0000-4000-8000-000000000405','00000000-0000-4000-8000-000000000401','tampered proposal','[{\"kind\":\"disable_agent\"}]',decode(repeat('43',32),'hex'));"; then
 echo "ERROR: run request accepted actions outside its playbook definition" >&2
 exit 1
fi

# The requester cannot approve their own request.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime; INSERT INTO aegis_authority.playbook_run_approvals (tenant_id,approval_id,run_id,decision,decision_reason) VALUES ('tenant-a','00000000-0000-4000-8000-000000000403','00000000-0000-4000-8000-000000000402','approved','self approval must fail');"; then
 echo "ERROR: requester approved their own playbook run" >&2
 exit 1
fi

# A distinct database login mapped to the same tenant can approve; this records
# approval only and does not execute the proposed action.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_approver;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.playbook_run_approvals
 (tenant_id,approval_id,run_id,decision,decision_reason)
VALUES
 ('tenant-a','00000000-0000-4000-8000-000000000404',
  '00000000-0000-4000-8000-000000000402','approved',
  'Second analyst approved the proposal for manual execution review');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Tenant B cannot see tenant A playbooks, requests, or approval evidence.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '0|0|0'
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_tenant_runtime;
SELECT (SELECT count(*) FROM aegis_authority.playbook_definitions),
       (SELECT count(*) FROM aegis_authority.playbook_run_requests),
       (SELECT count(*) FROM aegis_authority.playbook_run_approvals);
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Run requests and approvals are append-only for runtime identities.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime; UPDATE aegis_authority.playbook_run_requests SET request_reason='tampered' WHERE run_id='00000000-0000-4000-8000-000000000402';"; then
 echo "ERROR: playbook run request UPDATE succeeded" >&2
 exit 1
fi
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_a_approver; SET ROLE snarg_tenant_runtime; DELETE FROM aegis_authority.playbook_run_approvals WHERE approval_id='00000000-0000-4000-8000-000000000404';"; then
 echo "ERROR: playbook approval DELETE succeeded" >&2
 exit 1
fi

echo "Tenant-isolated guarded playbook definitions, two-person approvals, and append-only run evidence contract passed."
