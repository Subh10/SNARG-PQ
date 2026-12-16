#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"

# Tenant A creates a case, links alert evidence, and retrieves a metadata-only packet.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.telemetry_detection_rules
 (tenant_id,rule_id,rule_key,event_type,minimum_severity,alert_severity,threshold_count,window_seconds)
VALUES
 ('tenant-a','00000000-0000-4000-8000-000000000301','m4-investigation-rule',
  'agent.investigation.test','warning','high',1,300);
INSERT INTO aegis_authority.telemetry_events
 (tenant_id,producer_id,event_id,producer_type,environment,event_type,schema_version,occurred_at,severity,payload,payload_digest)
VALUES
 ('tenant-a','agent:m4-test','00000000-0000-4000-8000-000000000302','agent','test','agent.investigation.test',1,clock_timestamp(),'error','{"secret":"must-not-leak"}',decode(repeat('31',32),'hex'));
SELECT aegis_authority.evaluate_telemetry_detection('00000000-0000-4000-8000-000000000302');
INSERT INTO aegis_authority.investigation_cases
 (tenant_id,case_id,title,priority)
VALUES
 ('tenant-a','00000000-0000-4000-8000-000000000303','M4 contract investigation','high');
INSERT INTO aegis_authority.investigation_case_evidence
 (tenant_id,case_id,alert_id,producer_id,event_id)
SELECT 'tenant-a','00000000-0000-4000-8000-000000000303',
       a.alert_id,'agent:m4-test','00000000-0000-4000-8000-000000000302'
FROM aegis_authority.telemetry_alerts a
WHERE a.rule_id='00000000-0000-4000-8000-000000000301';
INSERT INTO aegis_authority.investigation_case_activity
 (tenant_id,activity_id,case_id,action,details)
VALUES
 ('tenant-a','00000000-0000-4000-8000-000000000304',
  '00000000-0000-4000-8000-000000000303','case_created','{"source":"contract-test"}');
SELECT aegis_authority.build_investigation_packet('00000000-0000-4000-8000-000000000303');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Packet contains stable evidence metadata, never the raw event payload.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'true|true|true|1'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
WITH packet AS (
 SELECT aegis_authority.build_investigation_packet(
  '00000000-0000-4000-8000-000000000303') AS p
)
SELECT p ? 'case',
       p->'evidence'->0 ? 'payload_digest_sha256',
       NOT (p->'evidence'->0 ? 'payload'),
       jsonb_array_length(p->'evidence')
FROM packet;
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Tenant B cannot see A's cases/evidence and cannot build a packet for A's case.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '0|0'
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_tenant_runtime;
SELECT (SELECT count(*) FROM aegis_authority.investigation_cases),
       (SELECT count(*) FROM aegis_authority.investigation_case_evidence);
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_b; SET ROLE snarg_tenant_runtime; SELECT aegis_authority.build_investigation_packet('00000000-0000-4000-8000-000000000303');"; then
 echo "ERROR: cross-tenant investigation packet succeeded" >&2
 exit 1
fi

# Activity history cannot be modified or deleted by the runtime role.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime; UPDATE aegis_authority.investigation_case_activity SET details='{}' WHERE activity_id='00000000-0000-4000-8000-000000000304';"; then
 echo "ERROR: investigation activity UPDATE succeeded" >&2
 exit 1
fi
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime; DELETE FROM aegis_authority.investigation_case_activity WHERE activity_id='00000000-0000-4000-8000-000000000304';"; then
 echo "ERROR: investigation activity DELETE succeeded" >&2
 exit 1
fi

echo "Tenant-isolated investigation cases, evidence packets, and append-only activity contract passed."
