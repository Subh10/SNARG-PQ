#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
MIGRATIONS="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql"
for name in \
  0001_agent_authority.sql \
  0002_durable_tool_execution.sql \
  0003_tenant_row_level_security.sql \
  0004_provider_attempt_ledger.sql \
  0005_workload_identity_registry.sql \
  0006_workload_verifier_profiles.sql \
  0007_verifier_profile_immutable_lifecycle.sql
do
  psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "${MIGRATIONS}/${name}"
done

# Seed an existing profile before migration 0008 to exercise historical backfill.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.workload_trust_issuers (
 tenant_id, issuer_id, environment, trust_domain, issuer_name,
 certificate_fingerprint, status, not_before, not_after, created_by
) VALUES
 ('tenant-a', 'issuer-a', 'prod', 'tenant-a.workloads.example', 'Tenant A root',
  decode(repeat('aa', 32), 'hex'), 'active',
  clock_timestamp() - interval '1 day', clock_timestamp() + interval '365 days', 'bootstrap'),
 ('tenant-b', 'issuer-b', 'prod', 'tenant-b.workloads.example', 'Tenant B root',
  decode(repeat('bb', 32), 'hex'), 'active',
  clock_timestamp() - interval '1 day', clock_timestamp() + interval '365 days', 'bootstrap');

INSERT INTO aegis_authority.workload_verifier_profiles (
 tenant_id, profile_id, profile_version, issuer_id, environment,
 trust_anchor_sha256, status, not_before, not_after, created_by
) VALUES (
 'tenant-a', 'root-profile', 4, 'issuer-a', 'prod',
 decode(repeat('aa', 32), 'hex'), 'active',
 clock_timestamp() - interval '1 hour', clock_timestamp() + interval '30 days',
 'human:bootstrap'
);
SQL

# Simulate an unsafe pre-existing owner role, a grantee, and an elevated role
# membership held by the owner. Migration 0008 must remove both directions.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE aegis_verifier_profile_allocator_owner LOGIN SUPERUSER CREATEDB CREATEROLE REPLICATION BYPASSRLS INHERIT;
CREATE ROLE aegis_allocator_owner_grantee NOLOGIN;
CREATE ROLE aegis_allocator_owner_parent SUPERUSER NOLOGIN;
GRANT aegis_verifier_profile_allocator_owner TO aegis_allocator_owner_grantee;
GRANT aegis_allocator_owner_parent TO aegis_verifier_profile_allocator_owner;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 \
  --file "${MIGRATIONS}/0008_verifier_profile_version_reservations.sql"

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
DO $allocator_role_test$
DECLARE
    v_role_oid oid;
BEGIN
    SELECT oid INTO v_role_oid
      FROM pg_roles
     WHERE rolname = 'aegis_verifier_profile_allocator_owner';

    IF v_role_oid IS NULL OR EXISTS (
        SELECT 1 FROM pg_roles
         WHERE oid = v_role_oid
           AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit)
    ) THEN
        RAISE EXCEPTION 'allocator owner role attributes are not hardened';
    END IF;

    IF EXISTS (SELECT 1 FROM pg_auth_members WHERE roleid = v_role_oid) THEN
        RAISE EXCEPTION 'allocator owner role is granted to another role';
    END IF;

    IF EXISTS (SELECT 1 FROM pg_auth_members WHERE member = v_role_oid) THEN
        RAISE EXCEPTION 'allocator owner role remains a member of another role';
    END IF;
END;
$allocator_role_test$;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE aegis_allocator_test NOLOGIN;
GRANT USAGE ON SCHEMA aegis_authority TO aegis_allocator_test;
GRANT SELECT ON
 aegis_authority.workload_trust_issuers,
 aegis_authority.workload_verifier_profiles,
 aegis_authority.workload_verifier_profile_counters,
 aegis_authority.workload_verifier_profile_version_reservations,
 aegis_authority.workload_verifier_profile_reservation_events
 TO aegis_allocator_test;
GRANT INSERT ON aegis_authority.workload_verifier_profiles TO aegis_allocator_test;
GRANT EXECUTE ON FUNCTION aegis_authority.reserve_workload_verifier_profile_version(
 text, text, text, bytea, timestamptz, timestamptz, text
) TO aegis_allocator_test;
SQL

# Backfill preserves the historical version and seeds the counter to its maximum.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '1|4|consumed'
SELECT
 (SELECT count(*) FROM aegis_authority.workload_verifier_profile_version_reservations
   WHERE tenant_id='tenant-a' AND profile_id='root-profile' AND profile_version=4),
 (SELECT highest_version FROM aegis_authority.workload_verifier_profile_counters
   WHERE tenant_id='tenant-a' AND profile_id='root-profile'),
 (SELECT status FROM aegis_authority.workload_verifier_profile_version_reservations
   WHERE tenant_id='tenant-a' AND profile_id='root-profile' AND profile_version=4);
SQL

# Deleting the old profile row must not delete its permanent reservation.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
DELETE FROM aegis_authority.workload_verifier_profiles
 WHERE tenant_id='tenant-a' AND profile_id='root-profile' AND profile_version=4;
SQL
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 1
SELECT count(*) FROM aegis_authority.workload_verifier_profile_version_reservations
 WHERE tenant_id='tenant-a' AND profile_id='root-profile' AND profile_version=4
   AND status='consumed';
SQL

# Allocate and consume version 5 through the restricted server-side allocator.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_allocator_test;
SELECT set_config('aegis.tenant_id', 'tenant-a', true);
SELECT set_config('aegis.actor_subject_id', 'human:registrar-a', true);
SELECT * FROM aegis_authority.reserve_workload_verifier_profile_version(
 'root-profile', 'issuer-a', 'prod', decode(repeat('aa', 32), 'hex'),
 clock_timestamp() - interval '1 hour', clock_timestamp() + interval '30 days',
 'rotation'
)
\gset
INSERT INTO aegis_authority.workload_verifier_profiles (
 tenant_id, profile_id, profile_version, version_reservation_id,
 issuer_id, environment, trust_anchor_sha256, status, not_before,
 not_after, created_by
)
SELECT tenant_id, profile_id, profile_version, reservation_id,
       issuer_id, environment, trust_anchor_sha256, 'pending',
       not_before, not_after, created_by
FROM aegis_authority.workload_verifier_profile_version_reservations
WHERE tenant_id = 'tenant-a'
  AND profile_id = 'root-profile'
  AND profile_version = :allocated_version
  AND reservation_id = :'allocated_reservation_id';
COMMIT;
SQL
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 1
SELECT count(*) FROM aegis_authority.workload_verifier_profiles
 WHERE tenant_id='tenant-a' AND profile_id='root-profile' AND profile_version=5;
SQL

# A reservation committed without registration is burned. The next allocation is 7.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_allocator_test;
SELECT set_config('aegis.tenant_id', 'tenant-a', true);
SELECT set_config('aegis.actor_subject_id', 'human:registrar-a', true);
SELECT * FROM aegis_authority.reserve_workload_verifier_profile_version(
 'root-profile', 'issuer-a', 'prod', decode(repeat('aa', 32), 'hex'),
 clock_timestamp() - interval '1 hour', clock_timestamp() + interval '30 days',
 'crash-before-registration'
);
COMMIT;
SQL
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '6|reserved'
SELECT profile_version, status
FROM aegis_authority.workload_verifier_profile_version_reservations
WHERE tenant_id='tenant-a' AND profile_id='root-profile' AND profile_version=6;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 7
BEGIN;
SET LOCAL ROLE aegis_allocator_test;
SELECT set_config('aegis.tenant_id', 'tenant-a', true);
SELECT set_config('aegis.actor_subject_id', 'human:registrar-a', true);
SELECT allocated_version
FROM aegis_authority.reserve_workload_verifier_profile_version(
 'root-profile', 'issuer-a', 'prod', decode(repeat('aa', 32), 'hex'),
 clock_timestamp() - interval '1 hour', clock_timestamp() + interval '30 days',
 'after-burn'
);
COMMIT;
SQL

# Wrong immutable configuration cannot consume the reservation; the transaction fails.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_allocator_test;
SELECT set_config('aegis.tenant_id', 'tenant-a', true);
INSERT INTO aegis_authority.workload_verifier_profiles (
 tenant_id, profile_id, profile_version, version_reservation_id,
 issuer_id, environment, trust_anchor_sha256, status, not_before,
 not_after, created_by
) SELECT tenant_id, profile_id, profile_version, reservation_id,
 issuer_id, environment, trust_anchor_sha256, 'pending', not_before,
 not_after, 'human:forged'
FROM aegis_authority.workload_verifier_profile_version_reservations
WHERE tenant_id='tenant-a' AND profile_id='root-profile' AND profile_version=6;
COMMIT;
SQL
then
  echo "ERROR: mismatched reservation configuration was accepted" >&2
  exit 1
fi

# Concurrent allocators for the same tenant/profile must receive distinct versions.
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
for slot in 1 2; do
  psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align >"${tmpdir}/${slot}.out" <<SQL &
BEGIN;
SET LOCAL ROLE aegis_allocator_test;
SELECT set_config('aegis.tenant_id', 'tenant-a', true);
SELECT set_config('aegis.actor_subject_id', 'human:parallel', true);
SELECT allocated_version
FROM aegis_authority.reserve_workload_verifier_profile_version(
 'parallel-profile', 'issuer-a', 'prod', decode(repeat('aa', 32), 'hex'),
 clock_timestamp() - interval '1 hour', clock_timestamp() + interval '30 days',
 'concurrency-test'
);
COMMIT;
SQL
done
wait
cat "${tmpdir}/1.out" "${tmpdir}/2.out" | grep -E '^[0-9]+$' | sort -n >"${tmpdir}/versions"
printf '1\n2\n' | diff - "${tmpdir}/versions"

# Tenant B cannot observe Tenant A's reservations through forced RLS.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_allocator_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.workload_verifier_profile_version_reservations
 WHERE tenant_id='tenant-a';
ROLLBACK;
SQL

# Reservation mutation/deletion and counter rollback are rejected.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_allocator_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
UPDATE aegis_authority.workload_verifier_profile_version_reservations
 SET profile_version = 99
 WHERE tenant_id='tenant-a' AND profile_id='root-profile' AND profile_version=6;
COMMIT;
SQL
then
  echo "ERROR: reservation mutation unexpectedly succeeded" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_allocator_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
DELETE FROM aegis_authority.workload_verifier_profile_version_reservations
 WHERE tenant_id='tenant-a' AND profile_id='root-profile' AND profile_version=6;
COMMIT;
SQL
then
  echo "ERROR: reservation deletion unexpectedly succeeded" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_allocator_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
UPDATE aegis_authority.workload_verifier_profile_counters
 SET highest_version = highest_version - 1
 WHERE tenant_id='tenant-a' AND profile_id='root-profile';
COMMIT;
SQL
then
  echo "ERROR: counter rollback unexpectedly succeeded" >&2
  exit 1
fi

echo "Verifier-profile version reservation contract passed"
