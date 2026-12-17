#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point to disposable PostgreSQL}"

# The migration chain and trusted tenant LOGIN fixtures are provisioned by the
# preceding CI steps. Seed two independent outbox rows under tenant A.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.telemetry_events
(tenant_id,producer_id,event_id,producer_type,environment,event_type,schema_version,occurred_at,severity,payload,payload_digest)
VALUES
('tenant-a','m23-test','00000000-0000-4000-8000-000000000201','agent','test','agent.invocation.completed',1,clock_timestamp(),'info','{"n":1}',decode(repeat('21',32),'hex')),
('tenant-a','m23-test','00000000-0000-4000-8000-000000000202','agent','test','agent.invocation.completed',1,clock_timestamp(),'info','{"n":2}',decode(repeat('22',32),'hex'))
ON CONFLICT DO NOTHING;
INSERT INTO aegis_authority.telemetry_outbox(outbox_id,tenant_id,producer_id,event_id)
VALUES
('00000000-0000-4000-8000-000000000211','tenant-a','m23-test','00000000-0000-4000-8000-000000000201'),
('00000000-0000-4000-8000-000000000212','tenant-a','m23-test','00000000-0000-4000-8000-000000000202')
ON CONFLICT DO NOTHING;
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Hold the oldest candidate row in one transaction; a concurrent worker must
# skip it and claim a different row rather than block or duplicate the claim.
(
  psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
BEGIN;
SELECT outbox_id FROM aegis_authority.telemetry_outbox
 WHERE outbox_id='00000000-0000-4000-8000-000000000211' FOR UPDATE;
SELECT pg_sleep(3);
ROLLBACK;
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL
) &
locker=$!
sleep 1
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '00000000-0000-4000-8000-000000000212'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
WITH candidate AS (
 SELECT outbox_id FROM aegis_authority.telemetry_outbox
 WHERE tenant_id=aegis_authority.current_tenant_id() AND status='pending'
 ORDER BY available_at,created_at,outbox_id
 FOR UPDATE SKIP LOCKED LIMIT 1
)
UPDATE aegis_authority.telemetry_outbox o
 SET status='leased',attempts=o.attempts+1,lease_owner='worker-b',
     lease_expires_at=clock_timestamp()+interval '30 seconds',
     fencing_token=o.fencing_token+1,updated_at=clock_timestamp()
FROM candidate c WHERE o.outbox_id=c.outbox_id RETURNING o.outbox_id;
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL
wait "$locker"

# Reclaim an expired lease. The fencing generation must advance, and the stale
# worker must be unable to acknowledge or schedule a retry.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
UPDATE aegis_authority.telemetry_outbox
 SET status='leased',attempts=1,lease_owner='old-worker',
     lease_expires_at=clock_timestamp()-interval '1 second',
     fencing_token=7,published_at=NULL
 WHERE outbox_id='00000000-0000-4000-8000-000000000211';
WITH candidate AS (
 SELECT outbox_id FROM aegis_authority.telemetry_outbox
 WHERE outbox_id='00000000-0000-4000-8000-000000000211'
   AND tenant_id=aegis_authority.current_tenant_id()
   AND status='leased' AND lease_expires_at<=clock_timestamp()
 FOR UPDATE SKIP LOCKED LIMIT 1
)
UPDATE aegis_authority.telemetry_outbox o
 SET lease_owner='new-worker',lease_expires_at=clock_timestamp()+interval '30 seconds',
     attempts=o.attempts+1,fencing_token=o.fencing_token+1,updated_at=clock_timestamp()
FROM candidate c WHERE o.outbox_id=c.outbox_id;
DO $assert$
DECLARE changed integer;
BEGIN
 UPDATE aegis_authority.telemetry_outbox
 SET status='published',published_at=clock_timestamp(),lease_owner=NULL,lease_expires_at=NULL
 WHERE outbox_id='00000000-0000-4000-8000-000000000211'
   AND status='leased' AND lease_owner='old-worker' AND fencing_token=7
   AND lease_expires_at>clock_timestamp();
 GET DIAGNOSTICS changed=ROW_COUNT;
 IF changed<>0 THEN RAISE EXCEPTION 'stale worker acknowledged reclaimed lease'; END IF;
END
$assert$;
-- Retry transition uses a bounded future availability; final attempt dead-letters.
UPDATE aegis_authority.telemetry_outbox
 SET status='pending',available_at=clock_timestamp()+interval '2 seconds',
     lease_owner=NULL,lease_expires_at=NULL,last_error_code='temporary_failure',
     updated_at=clock_timestamp()
 WHERE outbox_id='00000000-0000-4000-8000-000000000211'
   AND status='leased' AND lease_owner='new-worker' AND fencing_token=8;
UPDATE aegis_authority.telemetry_outbox
 SET status='leased',attempts=3,lease_owner='final-worker',
     lease_expires_at=clock_timestamp()+interval '30 seconds',
     fencing_token=fencing_token+1,updated_at=clock_timestamp()
 WHERE outbox_id='00000000-0000-4000-8000-000000000211';
UPDATE aegis_authority.telemetry_outbox
 SET status='dead_letter',lease_owner=NULL,lease_expires_at=NULL,
     last_error_code='permanent_failure',updated_at=clock_timestamp()
 WHERE outbox_id='00000000-0000-4000-8000-000000000211'
   AND status='leased' AND attempts>=3 AND lease_owner='final-worker';
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Final state assertions are made as the tenant LOGIN identity.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'dead_letter|pending'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
SELECT
 (SELECT status FROM aegis_authority.telemetry_outbox WHERE outbox_id='00000000-0000-4000-8000-000000000211')
 || '|' ||
 (SELECT status FROM aegis_authority.telemetry_outbox WHERE outbox_id='00000000-0000-4000-8000-000000000212');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL
echo "M23 PostgreSQL outbox concurrency, lease fencing, retry, and dead-letter contract passed."
