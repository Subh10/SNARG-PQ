#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"

# Tenant A configures a deterministic threshold rule and emits two matching events.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.telemetry_detection_rules
 (tenant_id,rule_id,rule_key,event_type,minimum_severity,alert_severity,threshold_count,window_seconds)
VALUES
 ('tenant-a','00000000-0000-4000-8000-000000000201','repeated-agent-failures',
  'agent.invocation.failed','warning','high',2,300);
INSERT INTO aegis_authority.telemetry_events
 (tenant_id,producer_id,event_id,producer_type,environment,event_type,schema_version,occurred_at,severity,payload,payload_digest)
VALUES
 ('tenant-a','agent:detector-a','00000000-0000-4000-8000-000000000202','agent','prod','agent.invocation.failed',1,clock_timestamp(),'error','{"reason":"timeout"}',decode(repeat('21',32),'hex')),
 ('tenant-a','agent:detector-a','00000000-0000-4000-8000-000000000203','agent','prod','agent.invocation.failed',1,clock_timestamp(),'error','{"reason":"upstream_unavailable"}',decode(repeat('22',32),'hex'));
SELECT aegis_authority.evaluate_telemetry_detection('00000000-0000-4000-8000-000000000202');
SELECT aegis_authority.evaluate_telemetry_detection('00000000-0000-4000-8000-000000000203');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# The alert and its event evidence are visible only to tenant A.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '1|2'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
SELECT (SELECT count(*) FROM aegis_authority.telemetry_alerts
        WHERE rule_id='00000000-0000-4000-8000-000000000201' AND status='open'),
       (SELECT count(*) FROM aegis_authority.telemetry_alert_evidence
        WHERE alert_id IN (SELECT alert_id FROM aegis_authority.telemetry_alerts
          WHERE rule_id='00000000-0000-4000-8000-000000000201'));
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '0|0|0'
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_tenant_runtime;
SELECT (SELECT count(*) FROM aegis_authority.telemetry_detection_rules),
       (SELECT count(*) FROM aegis_authority.telemetry_alerts),
       (SELECT count(*) FROM aegis_authority.telemetry_alert_evidence);
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# A caller cannot evaluate another tenant's event by guessing its UUID.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_b; SET ROLE snarg_tenant_runtime; SELECT aegis_authority.evaluate_telemetry_detection('00000000-0000-4000-8000-000000000202');"; then
 echo "ERROR: cross-tenant event evaluation succeeded" >&2
 exit 1
fi

echo "Tenant-isolated deterministic detection rules, threshold alerts, and event evidence contract passed."
