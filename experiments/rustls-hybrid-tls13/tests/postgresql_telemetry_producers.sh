#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point to disposable PostgreSQL}"
# CI database administrator provisions this fixture; runtime roles cannot.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.telemetry_producers
(tenant_id,producer_id,producer_type,environment,credential_digest,allowed_event_types)
VALUES ('tenant-a','m22-ci-producer','agent','test',decode(repeat('ab',32),'hex'),
        ARRAY['agent.invocation.completed','security.signal.test']);
SQL
# Tenant A sees its own producer grant.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '1'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
SELECT count(*) FROM aegis_authority.telemetry_producers WHERE producer_id='m22-ci-producer';
RESET ROLE; RESET SESSION AUTHORIZATION;
SQL
# Tenant B cannot see Tenant A's grant, even with a forged context GUC.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '0'
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_tenant_runtime;
SET snarg.tenant_id='tenant-a';
SELECT count(*) FROM aegis_authority.telemetry_producers WHERE producer_id='m22-ci-producer';
RESET ROLE; RESET SESSION AUTHORIZATION;
SQL
# Runtime cannot provision or mutate credentials.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
UPDATE aegis_authority.telemetry_producers SET status='revoked',
 revoked_at=clock_timestamp() WHERE producer_id='m22-ci-producer';
SQL
then echo "ERROR: runtime mutated producer credential registry" >&2; exit 1; fi
echo "M22 producer registry tenant isolation and administrative-only lifecycle contract passed."
