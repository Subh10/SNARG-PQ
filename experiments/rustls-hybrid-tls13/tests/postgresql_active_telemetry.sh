#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"
# M1 contract provisions tenant A/B login roles and their protected mappings.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
BEGIN;
SET snarg.tenant_id = 'tenant-b';
INSERT INTO aegis_authority.telemetry_events
(tenant_id,producer_id,event_id,producer_type,environment,event_type,schema_version,occurred_at,correlation_id,severity,payload,payload_digest)
VALUES ('tenant-a','agent:inventory-a','00000000-0000-4000-8000-000000000101','agent','prod','agent.invocation.completed',1,clock_timestamp(),'corr-a','info','{"outcome":"success"}',decode(repeat('ab',32),'hex'));
INSERT INTO aegis_authority.telemetry_outbox(outbox_id,tenant_id,producer_id,event_id)
VALUES ('00000000-0000-4000-8000-000000000102','tenant-a','agent:inventory-a','00000000-0000-4000-8000-000000000101');
COMMIT;
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '1|1'
SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime;
SELECT (SELECT count(*) FROM aegis_authority.telemetry_events),(SELECT count(*) FROM aegis_authority.telemetry_outbox);
RESET ROLE; RESET SESSION AUTHORIZATION;
SQL
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '0|0'
SET SESSION AUTHORIZATION snarg_test_tenant_b; SET ROLE snarg_tenant_runtime;
SELECT (SELECT count(*) FROM aegis_authority.telemetry_events),(SELECT count(*) FROM aegis_authority.telemetry_outbox);
RESET ROLE; RESET SESSION AUTHORIZATION;
SQL
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime;
SET snarg.tenant_id='tenant-b';
INSERT INTO aegis_authority.telemetry_events
(tenant_id,producer_id,event_id,producer_type,environment,event_type,schema_version,occurred_at,severity,payload,payload_digest)
VALUES ('tenant-b','forged','00000000-0000-4000-8000-000000000103','agent','prod','forged',1,clock_timestamp(),'info','{"x":1}',decode(repeat('cd',32),'hex'));
SQL
then echo "ERROR: telemetry accepted forged tenant identity" >&2; exit 1; fi
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.telemetry_events
(tenant_id,producer_id,event_id,producer_type,environment,event_type,schema_version,occurred_at,severity,payload,payload_digest)
VALUES ('tenant-a','agent:inventory-a','00000000-0000-4000-8000-000000000101','agent','prod','replay',1,clock_timestamp(),'info','{"outcome":"changed"}',decode(repeat('ef',32),'hex'));
SQL
then echo "ERROR: duplicate event identity accepted" >&2; exit 1; fi
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime; UPDATE aegis_authority.telemetry_events SET severity='critical' WHERE producer_id='agent:inventory-a';"; then
 echo "ERROR: telemetry event UPDATE succeeded" >&2; exit 1; fi
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime; DELETE FROM aegis_authority.telemetry_events WHERE producer_id='agent:inventory-a';"; then
 echo "ERROR: telemetry event DELETE succeeded" >&2; exit 1; fi
# A rolled-back event+outbox transaction must leave neither row.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime;
BEGIN;
INSERT INTO aegis_authority.telemetry_events
(tenant_id,producer_id,event_id,producer_type,environment,event_type,schema_version,occurred_at,severity,payload,payload_digest)
VALUES ('tenant-a','agent:inventory-a','00000000-0000-4000-8000-000000000104','agent','prod','agent.tool.started',1,clock_timestamp(),'notice','{"tool":"inventory.list"}',decode(repeat('12',32),'hex'));
INSERT INTO aegis_authority.telemetry_outbox(outbox_id,tenant_id,producer_id,event_id)
VALUES ('00000000-0000-4000-8000-000000000105','tenant-a','agent:inventory-a','00000000-0000-4000-8000-000000000104');
ROLLBACK;
RESET ROLE; RESET SESSION AUTHORIZATION;
SQL
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align --command="SELECT (SELECT count(*) FROM aegis_authority.telemetry_events WHERE event_id='00000000-0000-4000-8000-000000000104')=0 AND (SELECT count(*) FROM aegis_authority.telemetry_outbox WHERE outbox_id='00000000-0000-4000-8000-000000000105')=0;" | grep -qx t
# Tenant-scoped outbox state transition is allowed for the owning tenant.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime;
UPDATE aegis_authority.telemetry_outbox SET status='leased',attempts=attempts+1,lease_owner='worker-a',lease_expires_at=clock_timestamp()+interval '30 seconds',fencing_token=fencing_token+1
WHERE outbox_id='00000000-0000-4000-8000-000000000102' AND status='pending';
RESET ROLE; RESET SESSION AUTHORIZATION;
SQL
echo "Active telemetry PostgreSQL tenant isolation, append-only, replay uniqueness, and outbox atomicity contract passed."
