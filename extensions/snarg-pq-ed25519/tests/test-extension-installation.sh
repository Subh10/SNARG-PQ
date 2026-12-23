#!/usr/bin/env bash
set -euo pipefail

pg_version="${1:?usage: test-extension-installation.sh pg16|pg17}"
feature="${2:?usage: test-extension-installation.sh pg16|pg17}"
case "$pg_version:$feature" in
  pg16:pg16) port=28816 ;;
  pg17:pg17) port=28817 ;;
  *) echo "unsupported PostgreSQL target: $pg_version/$feature" >&2; exit 2 ;;
esac

manifest="extensions/snarg-pq-ed25519/Cargo.toml"
# Let pgrx perform its documented install + server-start sequence.  Feeding
# \q closes the interactive psql session after startup while leaving the
# managed PostgreSQL instance running for the privilege checks below.
printf '\\q\n' | cargo pgrx run --manifest-path "$manifest" \
  --no-default-features --features "$feature" --cargo=--locked "$pg_version"
cargo pgrx status all

admin_user="$(id -un)"
psql_bin="$(find "${PGRX_HOME:-$HOME/.pgrx}" -path "*/pgrx-install/bin/psql" -type f -print -quit)"
if [[ -z "$psql_bin" ]]; then
  echo "could not locate the pgrx-managed psql binary" >&2
  exit 1
fi
psql_base=("$psql_bin" -X -h 127.0.0.1 -p "$port" -U "$admin_user" -v ON_ERROR_STOP=1)
if ! "$psql_bin" --version >/dev/null; then
  echo "pgrx PostgreSQL client is unavailable" >&2
  exit 1
fi
pg_isready_bin="$(dirname "$psql_bin")/pg_isready"
if [[ ! -x "$pg_isready_bin" ]] || ! "$pg_isready_bin" -h 127.0.0.1 -p "$port" -t 30; then
  echo "pgrx PostgreSQL server did not become ready on port $port" >&2
  exit 1
fi
"${psql_base[@]}" -d postgres <<'SQL'
DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'snarg_pq_bootstrap_gate') THEN
    CREATE ROLE snarg_pq_bootstrap_gate LOGIN SUPERUSER;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'snarg_pq_runtime_install_gate') THEN
    CREATE ROLE snarg_pq_runtime_install_gate NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
  END IF;
END
$roles$;
CREATE DATABASE snarg_pq_install_gate OWNER snarg_pq_bootstrap_gate;
CREATE DATABASE snarg_pq_runtime_create_gate OWNER snarg_pq_runtime_install_gate;
SQL

psql_bootstrap=("$psql_bin" -X -h 127.0.0.1 -p "$port" -U snarg_pq_bootstrap_gate -v ON_ERROR_STOP=1)
"${psql_bootstrap[@]}" -d snarg_pq_install_gate <<'SQL'
CREATE EXTENSION snarg_pq_ed25519 WITH SCHEMA public;
DO $ownership$
DECLARE
  extension_owner name;
  function_owner name;
  extension_schema name;
BEGIN
  SELECT pg_get_userbyid(e.extowner), n.nspname
    INTO extension_owner, extension_schema
  FROM pg_extension e
  JOIN pg_namespace n ON n.oid = e.extnamespace
  WHERE e.extname = 'snarg_pq_ed25519';

  SELECT pg_get_userbyid(p.proowner)
    INTO function_owner
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'public'
    AND p.proname = 'snarg_pq_verify_tenant_assertion_v1';

  IF extension_owner IS DISTINCT FROM 'snarg_pq_bootstrap_gate'
     OR function_owner IS DISTINCT FROM 'snarg_pq_bootstrap_gate'
     OR extension_schema IS DISTINCT FROM 'public' THEN
    RAISE EXCEPTION 'extension ownership manifest mismatch: extension=%, function=%, schema=%',
      extension_owner, function_owner, extension_schema;
  END IF;
END
$ownership$;
REVOKE ALL ON FUNCTION public.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO snarg_pq_runtime_install_gate;
GRANT EXECUTE ON FUNCTION public.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea)
  TO snarg_pq_runtime_install_gate;
SET ROLE snarg_pq_runtime_install_gate;
DO $runtime$
BEGIN
  IF NOT public.snarg_pq_verify_tenant_assertion_v1(
    decode('534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f', 'hex'),
    decode('ebc198b8b8bfae7723278c3b31629f29de72829797ccc8c2ccce6d9436a4cff2', 'hex'),
    decode('d0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01', 'hex')
  ) THEN
    RAISE EXCEPTION 'least-privilege runtime verifier vector failed';
  END IF;
  BEGIN
    EXECUTE 'ALTER EXTENSION snarg_pq_ed25519 UPDATE';
    RAISE EXCEPTION 'runtime unexpectedly upgraded the extension';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$runtime$;
RESET ROLE;
SQL

# A second, clean database proves that a non-superuser cannot install this
# superuser-only extension even when it owns the target database.
"${psql_base[@]}" -d snarg_pq_runtime_create_gate <<'SQL'
SET ROLE snarg_pq_runtime_install_gate;
DO $install$
BEGIN
  BEGIN
    EXECUTE 'CREATE EXTENSION snarg_pq_ed25519 WITH SCHEMA public';
    RAISE EXCEPTION 'runtime unexpectedly installed the superuser-only extension';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$install$;
RESET ROLE;
SQL
