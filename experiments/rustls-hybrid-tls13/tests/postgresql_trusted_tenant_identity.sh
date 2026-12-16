#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
-- Simulated tenant LOGIN identities. The CI database administrator uses
-- SET SESSION AUTHORIZATION to exercise the same session_user value.
DO $roles$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'snarg_test_tenant_a') THEN
        CREATE ROLE snarg_test_tenant_a LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'snarg_test_tenant_b') THEN
        CREATE ROLE snarg_test_tenant_b LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'snarg_test_unmapped') THEN
        CREATE ROLE snarg_test_unmapped LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END;
$roles$;

GRANT snarg_tenant_runtime TO snarg_test_tenant_a, snarg_test_tenant_b, snarg_test_unmapped;
GRANT USAGE ON SCHEMA aegis_authority TO snarg_tenant_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA aegis_authority TO snarg_tenant_runtime;
REVOKE ALL ON aegis_authority.tenant_database_role_map FROM snarg_tenant_runtime;

INSERT INTO aegis_authority.tenant_database_role_map (database_role, tenant_id)
VALUES ('snarg_test_tenant_a', 'tenant-a'), ('snarg_test_tenant_b', 'tenant-b')
ON CONFLICT (database_role) DO UPDATE SET tenant_id = EXCLUDED.tenant_id, enabled = true;

INSERT INTO aegis_authority.agents (
    tenant_id, agent_id, display_name, purpose, owner_subject_id,
    agent_type, environment, status, model_policy_id
) VALUES
    ('tenant-a', 'identity-a', 'Tenant A fixture', 'RLS identity test', 'subject:a',
     'test', 'test', 'active', 'policy:a'),
    ('tenant-b', 'identity-b', 'Tenant B fixture', 'RLS identity test', 'subject:b',
     'test', 'test', 'active', 'policy:b')
ON CONFLICT (tenant_id, agent_id) DO NOTHING;
SQL

# Tenant A remains tenant A after attempting to forge the old/new custom GUC.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 1
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
SET snarg.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.agents WHERE agent_id IN ('identity-a', 'identity-b');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Tenant A cannot insert a row for Tenant B, even after setting the GUC to B.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
SET snarg.tenant_id = 'tenant-b';
INSERT INTO aegis_authority.agents (
    tenant_id, agent_id, display_name, purpose, owner_subject_id,
    agent_type, environment, status, model_policy_id
) VALUES ('tenant-b', 'forged-b', 'Must fail', 'GUC spoof attempt',
          'attacker', 'test', 'test', 'pending', 'policy:forged');
SQL
then
  echo "ERROR: Tenant A inserted a Tenant B row by spoofing snarg.tenant_id" >&2
  exit 1
fi

# Tenant A cannot read, update, or delete Tenant B's row.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
DO $assert$
DECLARE changed integer;
BEGIN
    UPDATE aegis_authority.agents
       SET display_name = 'tampered'
     WHERE agent_id = 'identity-b';
    GET DIAGNOSTICS changed = ROW_COUNT;
    IF changed <> 0 THEN RAISE EXCEPTION 'Tenant A updated Tenant B row'; END IF;

    DELETE FROM aegis_authority.agents WHERE agent_id = 'identity-b';
    GET DIAGNOSTICS changed = ROW_COUNT;
    IF changed <> 0 THEN RAISE EXCEPTION 'Tenant A deleted Tenant B row'; END IF;
END;
$assert$;
SELECT count(*) FROM aegis_authority.agents WHERE agent_id = 'identity-b';
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_test_tenant_b;"; then
  echo "ERROR: Tenant A assumed Tenant B's database login role" >&2
  exit 1
fi

# An unmapped database identity fails closed for reads and writes.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
SET SESSION AUTHORIZATION snarg_test_unmapped;
SET ROLE snarg_tenant_runtime;
SELECT count(*) FROM aegis_authority.agents WHERE agent_id IN ('identity-a', 'identity-b');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_unmapped;
SET ROLE snarg_tenant_runtime;
INSERT INTO aegis_authority.agents (
    tenant_id, agent_id, display_name, purpose, owner_subject_id,
    agent_type, environment, status, model_policy_id
) VALUES ('tenant-a', 'unmapped-write', 'Must fail', 'Unmapped identity',
          'attacker', 'test', 'test', 'pending', 'policy:forged');
SQL
then
  echo "ERROR: unmapped database identity wrote a tenant row" >&2
  exit 1
fi

# Tenant B resolves independently and sees only its own row.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 1
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_tenant_runtime;
SELECT count(*) FROM aegis_authority.agents WHERE agent_id IN ('identity-a', 'identity-b');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Runtime cannot read the protected role-to-tenant mapping or replace its resolver.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime; SELECT * FROM aegis_authority.tenant_database_role_map;"; then
  echo "ERROR: runtime role read protected tenant identity mapping" >&2
  exit 1
fi
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="SET SESSION AUTHORIZATION snarg_test_tenant_a; SET ROLE snarg_tenant_runtime; CREATE OR REPLACE FUNCTION aegis_authority.current_tenant_id() RETURNS text LANGUAGE sql AS 'SELECT ''tenant-b''';"; then
  echo "ERROR: runtime role replaced the tenant identity resolver" >&2
  exit 1
fi

echo "Trusted PostgreSQL tenant identity adversarial contract passed."
