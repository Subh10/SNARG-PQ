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
baseline_commit="3df14c6f2ddbda6580f1275a54c84c003659a9a0"
old_root="$(mktemp -d)"
trap 'rm -rf "$old_root"' EXIT

# Build the actual 0.1.0 source from the provider-spike base commit. This
# commit predates the provider-version SQL function added in 0.1.1.
git cat-file -e "${baseline_commit}^{commit}"
git archive "$baseline_commit" | tar -x -C "$old_root"
old_manifest="$old_root/extensions/snarg-pq-ed25519/Cargo.toml"
old_lock="$(dirname "$old_manifest")/Cargo.lock"
cp extensions/snarg-pq-ed25519/Cargo.lock "$old_lock"
python3 - "$old_lock" <<'PY'
from pathlib import Path
import sys

lock = Path(sys.argv[1])
text = lock.read_text()
old = 'name = "snarg-pq-ed25519"\nversion = "0.1.1"'
new = 'name = "snarg-pq-ed25519"\nversion = "0.1.0"'
if text.count(old) != 1:
    raise SystemExit("could not safely adapt the pinned extension lockfile to the 0.1.0 source")
lock.write_text(text.replace(old, new))
PY

# Install the real 0.1.0 source and start the managed PostgreSQL instance.
printf '\\q\n' | cargo pgrx run --manifest-path "$old_manifest" \
  --no-default-features --features "$feature" --cargo=--locked "$pg_version"
cargo pgrx status all

admin_user="$(id -un)"
psql_bin="$(find "${PGRX_HOME:-$HOME/.pgrx}" -path "*/pgrx-install/bin/psql" -type f -print -quit)"
pg_config_bin="$(find "${PGRX_HOME:-$HOME/.pgrx}" -path "*/pgrx-install/bin/pg_config" -type f -print -quit)"
if [[ -z "$psql_bin" || -z "$pg_config_bin" ]]; then
  echo "could not locate pgrx-managed PostgreSQL client/config tools" >&2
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
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'snarg_identity_owner') THEN
    CREATE ROLE snarg_identity_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
      NOREPLICATION NOBYPASSRLS NOINHERIT;
  END IF;
END
$roles$;
CREATE DATABASE snarg_pq_upgrade_gate OWNER snarg_pq_bootstrap_gate;
CREATE DATABASE snarg_pq_install_gate OWNER snarg_pq_bootstrap_gate;
CREATE DATABASE snarg_pq_runtime_create_gate OWNER snarg_pq_runtime_install_gate;
SQL

psql_bootstrap=("$psql_bin" -X -h 127.0.0.1 -p "$port" -U snarg_pq_bootstrap_gate -v ON_ERROR_STOP=1)

# Install 0.1.0 from its own generated SQL before replacing the extension
# binary with 0.1.1. The version-specific function must not exist yet.
"${psql_bootstrap[@]}" -d snarg_pq_upgrade_gate <<'SQL'
CREATE EXTENSION snarg_pq_ed25519 WITH SCHEMA public VERSION '0.1.0';
DO $old_version$
BEGIN
  IF (SELECT extversion FROM pg_extension WHERE extname = 'snarg_pq_ed25519') <> '0.1.0' THEN
    RAISE EXCEPTION 'expected the actual 0.1.0 extension installation';
  END IF;
  IF to_regprocedure('public.snarg_pq_ed25519_provider_version()') IS NOT NULL THEN
    RAISE EXCEPTION '0.1.0 unexpectedly contains the 0.1.1 provider metadata function';
  END IF;
END
$old_version$;
SQL

# Install the current 0.1.1 binary and both its install and upgrade SQL.
# Use the normal pgrx run lifecycle (and immediately quit its psql client):
# unlike --install-only, this leaves the managed PostgreSQL server running.
printf '\\q\\n' | cargo pgrx run --manifest-path "$manifest" \
  --no-default-features --features "$feature" --cargo=--locked "$pg_version"
extension_dir="$("$pg_config_bin" --sharedir)/extension"
migration="$extension_dir/snarg_pq_ed25519--0.1.0--0.1.1.sql"
if [[ ! -s "$migration" ]]; then
  echo "pgrx did not install the versioned 0.1.0-to-0.1.1 migration: $migration" >&2
  exit 1
fi
if ! "$pg_isready_bin" -h 127.0.0.1 -p "$port" -t 30; then
  echo "pgrx PostgreSQL server did not restart on port $port after extension installation" >&2
  exit 1
fi

# Transfer the existing verifier primitive to the protected identity owner before
# upgrading the extension. The upgrade must preserve this ownership and ACL.
"${psql_bootstrap[@]}" -d snarg_pq_upgrade_gate <<'SQL'
ALTER FUNCTION public.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea)
  OWNER TO snarg_identity_owner;
REVOKE ALL ON FUNCTION public.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea)
  FROM PUBLIC;
SQL

# Execute the genuine PostgreSQL extension upgrade as the bootstrap owner.
"${psql_bootstrap[@]}" -d snarg_pq_upgrade_gate <<'SQL'
ALTER EXTENSION snarg_pq_ed25519 UPDATE TO '0.1.1';
DO $upgrade$
DECLARE
  ext_version text;
  ext_owner name;
  verifier_owner name;
  metadata_owner name;
  metadata_value text;
BEGIN
  SELECT e.extversion, pg_get_userbyid(e.extowner)
    INTO ext_version, ext_owner
  FROM pg_extension e
  WHERE e.extname = 'snarg_pq_ed25519';

  SELECT pg_get_userbyid(p.proowner) INTO verifier_owner
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'public'
    AND p.proname = 'snarg_pq_verify_tenant_assertion_v1';

  SELECT pg_get_userbyid(p.proowner), p.prosrc
    INTO metadata_owner, metadata_value
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'public'
    AND p.proname = 'snarg_pq_ed25519_provider_version';

  IF ext_version IS DISTINCT FROM '0.1.1'
     OR ext_owner IS DISTINCT FROM 'snarg_pq_bootstrap_gate'
     OR verifier_owner IS DISTINCT FROM 'snarg_identity_owner'
     OR metadata_owner IS DISTINCT FROM 'snarg_pq_bootstrap_gate' THEN
    RAISE EXCEPTION 'upgrade ownership/version mismatch: version=%, extension owner=%, verifier owner=%, metadata owner=%',
      ext_version, ext_owner, verifier_owner, metadata_owner;
  END IF;

  IF public.snarg_pq_ed25519_provider_version() IS DISTINCT FROM '0.1.1' THEN
    RAISE EXCEPTION 'upgraded metadata function did not resolve to the 0.1.1 binary';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
    WHERE n.nspname = 'public'
      AND p.proname = 'snarg_pq_verify_tenant_assertion_v1'
      AND a.grantee = 0 AND a.privilege_type = 'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'extension upgrade restored PUBLIC verifier execution';
  END IF;
END
$upgrade$;
REVOKE ALL ON FUNCTION public.snarg_pq_ed25519_provider_version() FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO snarg_pq_runtime_install_gate;
GRANT EXECUTE ON FUNCTION public.snarg_pq_ed25519_provider_version()
  TO snarg_pq_runtime_install_gate;
SET ROLE snarg_pq_runtime_install_gate;
DO $runtime_upgrade$
BEGIN
  IF public.snarg_pq_ed25519_provider_version() <> '0.1.1' THEN
    RAISE EXCEPTION 'least-privilege runtime cannot execute the upgraded metadata API';
  END IF;
  BEGIN
    EXECUTE 'ALTER EXTENSION snarg_pq_ed25519 UPDATE TO ''0.1.1''';
    RAISE EXCEPTION 'runtime unexpectedly managed to update the extension';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$runtime_upgrade$;
RESET ROLE;
SQL

# Fresh installation is separately checked against the current 0.1.1 default.
"${psql_bootstrap[@]}" -d snarg_pq_install_gate <<'SQL'
CREATE EXTENSION snarg_pq_ed25519 WITH SCHEMA public;
DO $ownership$
DECLARE
  extension_owner name;
  verifier_owner name;
  metadata_owner name;
  extension_schema name;
BEGIN
  SELECT pg_get_userbyid(e.extowner), n.nspname
    INTO extension_owner, extension_schema
  FROM pg_extension e
  JOIN pg_namespace n ON n.oid = e.extnamespace
  WHERE e.extname = 'snarg_pq_ed25519';

  SELECT pg_get_userbyid(p.proowner) INTO verifier_owner
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'public'
    AND p.proname = 'snarg_pq_verify_tenant_assertion_v1';

  SELECT pg_get_userbyid(p.proowner) INTO metadata_owner
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'public'
    AND p.proname = 'snarg_pq_ed25519_provider_version';

  IF extension_owner IS DISTINCT FROM 'snarg_pq_bootstrap_gate'
     OR verifier_owner IS DISTINCT FROM 'snarg_pq_bootstrap_gate'
     OR metadata_owner IS DISTINCT FROM 'snarg_pq_bootstrap_gate'
     OR extension_schema IS DISTINCT FROM 'public' THEN
    RAISE EXCEPTION 'fresh-install ownership manifest mismatch: extension=%, verifier=%, metadata=%, schema=%',
      extension_owner, verifier_owner, metadata_owner, extension_schema;
  END IF;
END
$ownership$;
REVOKE ALL ON FUNCTION public.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.snarg_pq_ed25519_provider_version() FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO snarg_pq_runtime_install_gate;
GRANT EXECUTE ON FUNCTION public.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea)
  TO snarg_pq_runtime_install_gate;
GRANT EXECUTE ON FUNCTION public.snarg_pq_ed25519_provider_version()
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
  IF public.snarg_pq_ed25519_provider_version() <> '0.1.1' THEN
    RAISE EXCEPTION 'least-privilege runtime metadata function failed';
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
