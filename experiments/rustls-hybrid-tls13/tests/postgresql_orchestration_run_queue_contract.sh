#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"

# This contract extends the trusted orchestration persistence fixture from migration 0016.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
DO $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='snarg_test_tenant_a_worker') THEN
  CREATE ROLE snarg_test_tenant_a_worker LOGIN PASSWORD 'snarg_test_worker_only';
 END IF;
END;
$$;
GRANT snarg_tenant_runtime TO snarg_test_tenant_a_worker;
INSERT INTO aegis_authority.tenant_database_role_map (database_role,tenant_id,enabled)
VALUES ('snarg_test_tenant_a_worker','tenant-a',true)
ON CONFLICT (database_role) DO UPDATE SET tenant_id=EXCLUDED.tenant_id,enabled=true;
SQL

# The approved decision cannot be replayed against another workflow step.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET SESSION AUTHORIZATION snarg_test_tenant_a;
 SET ROLE snarg_tenant_runtime;
 INSERT INTO aegis_authority.orchestration_run_requests
 (tenant_id,run_id,workflow_id,workflow_version,approval_id,step_id,action_proposal,action_digest)
 VALUES ('tenant-a','00000000-0000-4000-8000-000000000799','workflow-a','1.0.0',
 '00000000-0000-4000-8000-000000000602','different-step',
 '{\"action\":\"collect_evidence\"}',decode(repeat('aa',32),'hex'));
"; then
 echo "ERROR: approval was reused for a different workflow step" >&2
 exit 1
fi

# Tenant A requester creates an approved run request bound to the immutable approval.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.orchestration_run_requests
 (tenant_id,run_id,workflow_id,workflow_version,approval_id,step_id,action_proposal,action_digest)
VALUES
 ('tenant-a','00000000-0000-4000-8000-000000000701','workflow-a','1.0.0',
  '00000000-0000-4000-8000-000000000602','step-review',
  '{"action":"collect_evidence","target":"artifact:123","mode":"proposal_only"}',
  decode(repeat('ab',32),'hex'));
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# A dedicated worker LOGIN claims one pending run; the lease is fenced and audited.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_tenant_runtime;
WITH candidate AS MATERIALIZED (
 SELECT tenant_id,run_id,status
 FROM aegis_authority.orchestration_run_requests
 WHERE status='pending'
 ORDER BY created_at
 FOR UPDATE SKIP LOCKED
 LIMIT 1
), claimed AS (
 UPDATE aegis_authority.orchestration_run_requests r
 SET status='leased',lease_owner=session_user,
     lease_expires_at=clock_timestamp()+interval '30 seconds',
     fencing_token=r.fencing_token+1
 FROM candidate c
 WHERE r.tenant_id=c.tenant_id AND r.run_id=c.run_id
 RETURNING r.tenant_id,r.run_id,r.fencing_token,r.lease_owner,r.lease_expires_at
)
INSERT INTO aegis_authority.orchestration_run_lease_events
 (tenant_id,event_id,run_id,fencing_token,lease_owner,event_type,lease_expires_at)
SELECT tenant_id,'00000000-0000-4000-8000-000000000702',run_id,
       fencing_token,lease_owner,'acquired',lease_expires_at
FROM claimed;
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# A stale fencing token cannot be represented as current lease evidence.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
 SET ROLE snarg_tenant_runtime;
 INSERT INTO aegis_authority.orchestration_run_lease_events
 (tenant_id,event_id,run_id,fencing_token,lease_owner,event_type,lease_expires_at)
 VALUES ('tenant-a','00000000-0000-4000-8000-000000000703',
 '00000000-0000-4000-8000-000000000701',0,'snarg_test_tenant_a_worker',
 'acquired',clock_timestamp()+interval '30 seconds');
"; then
 echo "ERROR: stale orchestration lease token was accepted" >&2
 exit 1
fi

# Tenant B cannot see tenant A's queue even when spoofing the legacy GUC.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '0|0'
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_tenant_runtime;
SET snarg.tenant_id='tenant-a';
SELECT (SELECT count(*) FROM aegis_authority.orchestration_run_requests),
       (SELECT count(*) FROM aegis_authority.orchestration_run_lease_events);
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Proposal and lease evidence are immutable; no dispatch/connector table is touched.
for sql in \
 "UPDATE aegis_authority.orchestration_run_requests SET action_proposal='{}' WHERE run_id='00000000-0000-4000-8000-000000000701'" \
 "DELETE FROM aegis_authority.orchestration_run_lease_events WHERE event_id='00000000-0000-4000-8000-000000000702'"; do
 if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_a_worker; SET ROLE snarg_tenant_runtime; $sql;"; then
  echo "ERROR: orchestration run evidence mutation succeeded: $sql" >&2
  exit 1
 fi
done

echo "Trusted approval-bound orchestration run queue and fenced lease contract passed."
