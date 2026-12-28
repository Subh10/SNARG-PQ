#!/usr/bin/env bash
set -euo pipefail

pg_version="${1:?usage: test-protected-provider-bootstrap.sh pg16|pg17}"
feature="${2:?usage: test-protected-provider-bootstrap.sh pg16|pg17}"
case "$pg_version:$feature" in
  pg16:pg16) port=28816 ;;
  pg17:pg17) port=28817 ;;
  *) echo "unsupported PostgreSQL target: $pg_version/$feature" >&2; exit 2 ;;
esac

psql_bin="$(find "${PGRX_HOME:-$HOME/.pgrx}" -path "*/pgrx-install/bin/psql" -type f -print -quit)"
if [[ -z "$psql_bin" ]]; then
  echo "could not locate pgrx-managed PostgreSQL client" >&2
  exit 1
fi
pg_isready_bin="$(dirname "$psql_bin")/pg_isready"
admin_user="$(id -un)"
if [[ ! -x "$pg_isready_bin" ]] || ! "$pg_isready_bin" -h 127.0.0.1 -p "$port" -t 30; then
  echo "pgrx PostgreSQL server is not ready on port $port" >&2
  exit 1
fi

psql_admin=("$psql_bin" -X -h 127.0.0.1 -p "$port" -U "$admin_user" -v ON_ERROR_STOP=1)
"${psql_admin[@]}" -d postgres <<'SQL'
DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'snarg_control_owner') THEN
    CREATE ROLE snarg_control_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
      NOREPLICATION NOBYPASSRLS NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'snarg_identity_owner') THEN
    CREATE ROLE snarg_identity_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
      NOREPLICATION NOBYPASSRLS NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'snarg_identity_migrator') THEN
    CREATE ROLE snarg_identity_migrator LOGIN PASSWORD 'snarg_identity_migrator_test'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'snarg_identity_runtime') THEN
    CREATE ROLE snarg_identity_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
      NOREPLICATION NOBYPASSRLS NOINHERIT;
  END IF;
END
$roles$;
GRANT snarg_identity_owner TO snarg_identity_migrator
  WITH INHERIT FALSE, SET TRUE;
CREATE DATABASE snarg_identity_bootstrap_gate;
GRANT CONNECT ON DATABASE snarg_identity_bootstrap_gate TO snarg_identity_migrator;
GRANT CREATE ON DATABASE snarg_identity_bootstrap_gate TO snarg_identity_owner;
SQL

# Prove the actual migration LOGIN can assume the NOLOGIN owner only through
# SET ROLE, and has no inherited/direct access after RESET ROLE.
psql_migrator=("$psql_bin" -X -h 127.0.0.1 -p "$port" -U snarg_identity_migrator -v ON_ERROR_STOP=1)
PGPASSWORD=snarg_identity_migrator_test "${psql_migrator[@]}" -d snarg_identity_bootstrap_gate <<'SQL'
SET ROLE snarg_identity_owner;
CREATE SCHEMA snarg_identity_probe AUTHORIZATION snarg_identity_owner;
CREATE TABLE snarg_identity_probe.migration_owner_probe (id integer PRIMARY KEY);
RESET ROLE;

DO $migrator_denials$
BEGIN
  BEGIN
    EXECUTE 'CREATE TABLE snarg_identity_probe.migrator_must_not_create (id integer)';
    RAISE EXCEPTION 'migrator LOGIN unexpectedly retained direct CREATE capability';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM 1 FROM snarg_identity_probe.migration_owner_probe;
    RAISE EXCEPTION 'migrator LOGIN unexpectedly read identity-owner objects';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$migrator_denials$;
SQL

# Privileged stage: install outside public. Application and migration roles
# never receive bootstrap credentials or extension ownership.
"${psql_admin[@]}" -d snarg_identity_bootstrap_gate <<'SQL'
CREATE SCHEMA snarg_provider AUTHORIZATION snarg_identity_owner;
CREATE EXTENSION snarg_pq_ed25519 WITH SCHEMA snarg_provider VERSION '0.1.1';

ALTER FUNCTION snarg_provider.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea)
  OWNER TO snarg_identity_owner;
ALTER FUNCTION snarg_provider.snarg_pq_tenant_assertion_v1_scope(bytea)
  OWNER TO snarg_identity_owner;
ALTER FUNCTION snarg_provider.snarg_pq_tenant_assertion_v1_execution_context(bytea)
  OWNER TO snarg_identity_owner;
ALTER FUNCTION snarg_provider.snarg_pq_tenant_assertion_v1_claims(bytea)
  OWNER TO snarg_identity_owner;
REVOKE ALL ON SCHEMA snarg_provider FROM PUBLIC;
REVOKE ALL ON FUNCTION
  snarg_provider.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea),
  snarg_provider.snarg_pq_tenant_assertion_v1_scope(bytea),
  snarg_provider.snarg_pq_tenant_assertion_v1_execution_context(bytea),
  snarg_provider.snarg_pq_tenant_assertion_v1_claims(bytea)
  FROM PUBLIC;
GRANT USAGE ON SCHEMA snarg_provider TO snarg_identity_owner;
GRANT EXECUTE ON FUNCTION
  snarg_provider.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea),
  snarg_provider.snarg_pq_tenant_assertion_v1_scope(bytea),
  snarg_provider.snarg_pq_tenant_assertion_v1_execution_context(bytea),
  snarg_provider.snarg_pq_tenant_assertion_v1_claims(bytea)
  TO snarg_identity_owner;

DO $ownership$
DECLARE
  extension_owner name;
  schema_owner name;
  function_owner name;
  function_public_execute boolean;
BEGIN
  SELECT pg_get_userbyid(e.extowner) INTO extension_owner
    FROM pg_extension e WHERE e.extname = 'snarg_pq_ed25519';
  SELECT pg_get_userbyid(n.nspowner) INTO schema_owner
    FROM pg_namespace n WHERE n.nspname = 'snarg_provider';
  SELECT pg_get_userbyid(p.proowner),
         EXISTS (
           SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
           WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'
         )
    INTO function_owner, function_public_execute
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
   WHERE n.nspname = 'snarg_provider'
     AND p.proname = 'snarg_pq_verify_tenant_assertion_v1';

  IF extension_owner <> current_user THEN
    RAISE EXCEPTION 'extension must remain owned by privileged bootstrap identity: %', extension_owner;
  END IF;
  IF schema_owner <> 'snarg_identity_owner' OR function_owner <> 'snarg_identity_owner' THEN
    RAISE EXCEPTION 'protected provider ownership mismatch: schema=%, function=%',
      schema_owner, function_owner;
  END IF;
  IF function_public_execute THEN
    RAISE EXCEPTION 'PUBLIC must not execute the raw verifier primitive';
  END IF;
END
$ownership$;

SET ROLE snarg_identity_owner;
DO $identity_owner$
BEGIN
  IF NOT snarg_provider.snarg_pq_verify_tenant_assertion_v1(
    decode('534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f', 'hex'),
    decode('ebc198b8b8bfae7723278c3b31629f29de72829797ccc8c2ccce6d9436a4cff2', 'hex'),
    decode('d0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01', 'hex')
  ) THEN
    RAISE EXCEPTION 'protected identity owner could not execute valid provider vector';
  END IF;
END
$identity_owner$;
RESET ROLE;

DO $negative$
BEGIN
  BEGIN
    SET ROLE snarg_identity_runtime;
    PERFORM snarg_provider.snarg_pq_verify_tenant_assertion_v1(decode('00','hex'), decode('00','hex'), decode('00','hex'));
    RAISE EXCEPTION 'ordinary runtime unexpectedly executed provider primitive';
  EXCEPTION WHEN insufficient_privilege THEN
    RESET ROLE;
  END;
  BEGIN
    SET ROLE snarg_identity_migrator;
    PERFORM snarg_provider.snarg_pq_verify_tenant_assertion_v1(decode('00','hex'), decode('00','hex'), decode('00','hex'));
    RAISE EXCEPTION 'migration login unexpectedly executed provider primitive';
  EXCEPTION WHEN insufficient_privilege THEN
    RESET ROLE;
  END;
END
$negative$;

SET ROLE snarg_identity_owner;
DO $no_extension_ddl$
BEGIN
  BEGIN
    EXECUTE 'ALTER EXTENSION snarg_pq_ed25519 UPDATE';
    RAISE EXCEPTION 'identity owner unexpectedly updated extension';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    EXECUTE 'DROP EXTENSION snarg_pq_ed25519';
    RAISE EXCEPTION 'identity owner unexpectedly dropped extension';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$no_extension_ddl$;
RESET ROLE;
SQL

"${psql_admin[@]}" -d postgres <<'SQL'
CREATE DATABASE snarg_identity_migrator_gate OWNER snarg_identity_migrator;
SQL
psql_migrator=("$psql_bin" -X -h 127.0.0.1 -p "$port" -U snarg_identity_migrator -v ON_ERROR_STOP=1)
"${psql_migrator[@]}" -d snarg_identity_migrator_gate <<'SQL'
DO $install$
BEGIN
  BEGIN
    EXECUTE 'CREATE EXTENSION snarg_pq_ed25519 WITH SCHEMA public';
    RAISE EXCEPTION 'non-superuser migrator unexpectedly installed provider extension';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$install$;
SQL

# Apply the production identity API migrations with the native provider installed.
# This is a disposable PG16/17 acceptance database, not a production deployment.
for migration in \
  services/snarg-pq-migrator/migrations/0001_production_identity_trust_anchor_registry.sql \
  services/snarg-pq-migrator/migrations/0002_production_transaction_scoped_tenant_assertion_challenges.sql \
  services/snarg-pq-migrator/migrations/0003_production_tenant_assertion_verifier.sql \
  services/snarg-pq-migrator/migrations/0004_transaction_bound_verified_identity_binding.sql; do
  "${psql_admin[@]}" -1 -d snarg_identity_bootstrap_gate -f "$migration"
done
"${psql_admin[@]}" -d postgres -c \
  "REVOKE CREATE ON DATABASE snarg_identity_bootstrap_gate FROM snarg_identity_owner"

# Generate a fresh Ed25519 key and assertion for the live database-issued
# challenge, then exercise the production SECURITY DEFINER wrapper as runtime.
export SNARG_PQ_PRODUCTION_PROVIDER_TEST_DATABASE_URL="postgresql://${admin_user}@127.0.0.1:${port}/snarg_identity_bootstrap_gate?sslmode=disable"
cargo test --manifest-path extensions/snarg-pq-ed25519/Cargo.toml \
  --no-default-features --features "$feature" \
  --test production_identity_acceptance -- --nocapture

# Build the registry and prove the trusted verifier before adding challenge state.
"${psql_admin[@]}" -d snarg_identity_bootstrap_gate -f extensions/snarg-pq-ed25519/tests/trusted-verifier-fixture.sql

# Apply the existing challenge primitives atomically so SET LOCAL ROLE remains effective.
"${psql_admin[@]}" -1 -d snarg_identity_bootstrap_gate \
  -f services/snarg-pq-migrator/tests/fixtures/canonical_authority_migrations/0002_tenant_assertion_challenges.sql

# Compose verification, challenge consumption, rollback/retry, replay denial, and runtime denial.
"${psql_admin[@]}" -d snarg_identity_bootstrap_gate \
  -f extensions/snarg-pq-ed25519/tests/trusted-challenge-binding-fixture.sql

echo "Protected provider bootstrap and challenge-binding boundary passed on $pg_version"
