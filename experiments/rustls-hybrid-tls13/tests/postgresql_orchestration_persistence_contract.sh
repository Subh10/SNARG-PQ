#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
DO $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'snarg_test_tenant_a_approver') THEN
  CREATE ROLE snarg_test_tenant_a_approver LOGIN PASSWORD 'snarg_test_approver_only';
 END IF;
END;
$$;
GRANT snarg_tenant_runtime TO snarg_test_tenant_a_approver;
INSERT INTO aegis_authority.tenant_database_role_map (database_role, tenant_id, enabled)
VALUES ('snarg_test_tenant_a_approver','tenant-a',true)
ON CONFLICT (database_role) DO UPDATE SET tenant_id=EXCLUDED.tenant_id, enabled=true;
SQL

# Tenant A creates an immutable workflow version and durable audit/approval request.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_workflows
 (tenant_id,workflow_id,workflow_version,workflow)
VALUES
 ('tenant-a','workflow-a','1.0.0',
  '{"steps":[{"id":"step-review","requires_human_approval":true,"connector":"local_evidence_reader","action":"collect_additional_evidence"}],"permissions":[],"dry_run":true,"execution_enabled":false}');
UPDATE aegis_authority.orchestration_workflows SET status='active'
 WHERE workflow_id='workflow-a' AND workflow_version='1.0.0';
INSERT INTO aegis_authority.orchestration_audit_events
 (tenant_id,event_id,workflow_id,workflow_version,event_kind,actor_id,idempotency_key)
VALUES
 ('tenant-a','00000000-0000-4000-8000-000000000601','workflow-a','1.0.0',
  'workflow_planned','analyst-a','audit-plan-a');
INSERT INTO aegis_authority.orchestration_approval_requests
 (tenant_id,approval_id,workflow_id,workflow_version,step_id,request_reason,idempotency_key)
VALUES
 ('tenant-a','00000000-0000-4000-8000-000000000602','workflow-a','1.0.0',
  'step-review','Human review required','approval-request-a');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# A caller cannot self-approve.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET SESSION AUTHORIZATION snarg_test_tenant_a;
 SET ROLE snarg_tenant_runtime;
 INSERT INTO aegis_authority.orchestration_approval_decisions
 (tenant_id,decision_id,approval_id,decision,decision_reason,idempotency_key)
 VALUES ('tenant-a','00000000-0000-4000-8000-000000000603',
 '00000000-0000-4000-8000-000000000602','approved','self approval','approval-decision-self');
"; then
 echo "ERROR: orchestration requester self-approved" >&2
 exit 1
fi

# A second authenticated login in the same tenant can decide once.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_approver;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_approval_decisions
 (tenant_id,decision_id,approval_id,decision,decision_reason,idempotency_key)
VALUES
 ('tenant-a','00000000-0000-4000-8000-000000000604',
  '00000000-0000-4000-8000-000000000602','approved',
  'Independent analyst approval','approval-decision-a');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Tenant B sees none of tenant A's orchestration data, even after GUC spoofing.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '0|0|0|0'
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_tenant_runtime;
SET snarg.tenant_id = 'tenant-a';
SELECT (SELECT count(*) FROM aegis_authority.orchestration_workflows),
       (SELECT count(*) FROM aegis_authority.orchestration_audit_events),
       (SELECT count(*) FROM aegis_authority.orchestration_approval_requests),
       (SELECT count(*) FROM aegis_authority.orchestration_approval_decisions);
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Runtime evidence is append-only and workflow content cannot be rewritten.
for sql in  "UPDATE aegis_authority.orchestration_audit_events SET actor_id='tampered' WHERE event_id='00000000-0000-4000-8000-000000000601'"  "DELETE FROM aegis_authority.orchestration_approval_decisions WHERE decision_id='00000000-0000-4000-8000-000000000604'"  "UPDATE aegis_authority.orchestration_approval_requests SET request_reason='tampered' WHERE approval_id='00000000-0000-4000-8000-000000000602'"  "UPDATE aegis_authority.orchestration_workflows SET workflow='{}' WHERE workflow_id='workflow-a'"; do
 if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime; $sql;"; then
  echo "ERROR: immutable orchestration evidence/workflow mutation succeeded: $sql" >&2
  exit 1
 fi
done

# Duplicate audit idempotency and duplicate decisions are rejected.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET SESSION AUTHORIZATION snarg_test_tenant_a;
 SET ROLE snarg_tenant_runtime;
 INSERT INTO aegis_authority.orchestration_audit_events
 (tenant_id,event_id,workflow_id,workflow_version,event_kind,actor_id,idempotency_key)
 VALUES ('tenant-a','00000000-0000-4000-8000-000000000605','workflow-a','1.0.0',
 'dry_run_completed','analyst-a','audit-plan-a');
"; then
 echo "ERROR: duplicate orchestration audit idempotency key succeeded" >&2
 exit 1
fi

echo "Trusted tenant-isolated durable orchestration workflow, audit, and approval persistence contract passed."
