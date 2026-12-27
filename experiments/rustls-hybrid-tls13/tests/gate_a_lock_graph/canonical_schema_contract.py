#!/usr/bin/env python3
"""Apply and inspect the canonical authority plus challenge fixtures on PG16/17.

The challenge SQL is test-only. This diagnostic is not Gate A identity acceptance.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import socket
import sys
from pathlib import Path
from urllib.parse import urlparse

import psycopg2
from psycopg2 import sql

ROOT = Path(__file__).resolve().parents[4]
MIGRATIONS = ROOT / "services/snarg-pq-migrator/tests/fixtures/canonical_authority_migrations"
MIGRATION = MIGRATIONS / "0001_canonical_authority.sql"
CHALLENGE_MIGRATION = MIGRATIONS / "0002_tenant_assertion_challenges.sql"
TRUST_ANCHOR_MIGRATION = MIGRATIONS / "0003_trusted_anchor_registry.sql"
EXPECTED_TABLES = {
    "tenants", "principals", "memberships", "tenant_authority_state",
    "catalogue_state", "roles", "permissions", "role_permissions",
    "membership_roles", "authorization_decisions", "authority_audit",
    "authority_audit_outbox", "tenant_assertion_challenges",
    "trust_anchor_scopes", "trust_anchor_revisions",
}
EXPECTED_TRIGGERS = {
    "tenant_epoch_insert", "tenant_epoch_update", "principal_epoch_update",
    "membership_epoch_change", "membership_role_epoch_change",
    "role_catalogue_version", "permission_catalogue_version",
    "role_permission_catalogue_version", "authority_audit_enqueue_outbox",
    "tenant_assertion_challenge_lifecycle_guard",
    "tenant_assertion_challenge_no_truncate",
    "trust_anchor_scope_permanent", "trust_anchor_scope_no_truncate",
    "trust_anchor_revision_immutable", "trust_anchor_revision_no_truncate",
    "trust_anchor_registration_scope_lock",
}


def validate_dsn(dsn: str) -> str:
    parsed = urlparse(dsn)
    if parsed.scheme not in ("postgres", "postgresql") or not parsed.hostname:
        raise SystemExit("GATE_A_DATABASE_URL must be a PostgreSQL URL with an explicit host")
    try:
        addresses = socket.getaddrinfo(parsed.hostname, None)
    except OSError as exc:
        raise SystemExit(f"Cannot resolve database host: {exc}") from exc
    if not addresses or not all(ipaddress.ip_address(item[4][0]).is_loopback for item in addresses):
        raise SystemExit("Refusing non-loopback PostgreSQL host")
    dbname = parsed.path.lstrip("/")
    if not dbname.startswith("snarg_gate_a_"):
        raise SystemExit("Disposable database name must start with snarg_gate_a_")
    return dbname


def main() -> int:
    dsn = os.environ.get("GATE_A_DATABASE_URL")
    if not dsn:
        raise SystemExit("GATE_A_DATABASE_URL is required")
    dbname = validate_dsn(dsn)
    for migration in (MIGRATION, CHALLENGE_MIGRATION, TRUST_ANCHOR_MIGRATION):
        if not migration.is_file():
            raise SystemExit(f"Fixture migration not found: {migration}")
    migration_sql = MIGRATION.read_text(encoding="utf-8")
    challenge_sql = CHALLENGE_MIGRATION.read_text(encoding="utf-8")
    trust_anchor_sql = TRUST_ANCHOR_MIGRATION.read_text(encoding="utf-8")

    conn = psycopg2.connect(
        dsn, connect_timeout=5, application_name="gate-a-canonical-schema-contract"
    )
    try:
        conn.autocommit = True
        with conn.cursor() as cur:
            cur.execute("SELECT current_setting('server_version_num')::int")
            version = cur.fetchone()[0]
            if not 160000 <= version < 180000:
                raise AssertionError(f"Expected PostgreSQL 16 or 17, got {version}")
            cur.execute("SELECT to_regnamespace('snarg_control')")
            if cur.fetchone()[0] is not None:
                raise AssertionError("Refusing to run: snarg_control already exists")
            cur.execute("""
                DO $role$
                BEGIN
                    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'snarg_control_owner') THEN
                        CREATE ROLE snarg_control_owner NOLOGIN;
                    END IF;
                END
                $role$;
            """)
            cur.execute(
                sql.SQL("GRANT CREATE ON DATABASE {} TO snarg_control_owner").format(
                    sql.Identifier(dbname)
                )
            )

        conn.autocommit = False
        with conn.cursor() as cur:
            cur.execute(migration_sql)
            cur.execute(challenge_sql)
            cur.execute(trust_anchor_sql)
        conn.commit()

        conn.autocommit = True
        with conn.cursor() as cur:
            cur.execute(
                sql.SQL("REVOKE CREATE ON DATABASE {} FROM snarg_control_owner").format(
                    sql.Identifier(dbname)
                )
            )
        conn.autocommit = False

        with conn.cursor() as cur:
            cur.execute("""
                SELECT tablename FROM pg_tables
                 WHERE schemaname = 'snarg_control'
            """)
            tables = {row[0] for row in cur.fetchall()}
            missing_tables = sorted(EXPECTED_TABLES - tables)
            if missing_tables:
                raise AssertionError(f"Missing canonical fixture tables: {missing_tables}")

            cur.execute("""
                SELECT t.tgname
                  FROM pg_trigger t
                  JOIN pg_class c ON c.oid = t.tgrelid
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = 'snarg_control' AND NOT t.tgisinternal
            """)
            triggers = {row[0] for row in cur.fetchall()}
            missing_triggers = sorted(EXPECTED_TRIGGERS - triggers)
            if missing_triggers:
                raise AssertionError(f"Missing expected fixture triggers: {missing_triggers}")

            cur.execute("""
                SELECT count(*)
                  FROM pg_class c
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                  CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) a
                 WHERE n.nspname = 'snarg_control' AND a.grantee = 0
            """)
            public_table_acl_entries = cur.fetchone()[0]
            if public_table_acl_entries:
                raise AssertionError(f"PUBLIC table ACL entries found: {public_table_acl_entries}")

            cur.execute("""
                SELECT count(*) FROM pg_constraint
                 WHERE conrelid = 'snarg_control.trust_anchor_revisions'::regclass
                   AND contype = 'f'
                   AND confrelid <> 'snarg_control.trust_anchor_scopes'::regclass
            """)
            trust_anchor_external_foreign_keys = cur.fetchone()[0]
            if trust_anchor_external_foreign_keys:
                raise AssertionError("Trust-anchor revisions unexpectedly reference authority relations")

            cur.execute("""
                SELECT count(*)
                  FROM pg_proc p
                  JOIN pg_namespace n ON n.oid = p.pronamespace
                  CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
                 WHERE n.nspname = 'snarg_control' AND a.grantee = 0
                   AND a.privilege_type = 'EXECUTE'
            """)
            public_function_execute_entries = cur.fetchone()[0]
            if public_function_execute_entries:
                raise AssertionError("PUBLIC can execute protected challenge or authority functions")

            cur.execute("""
                SELECT count(*)
                  FROM pg_constraint
                 WHERE conrelid = 'snarg_control.tenant_assertion_challenges'::regclass
                   AND contype = 'f'
            """)
            challenge_foreign_keys = cur.fetchone()[0]
            if challenge_foreign_keys:
                raise AssertionError("Challenge fixture unexpectedly adds foreign-key lock edges")

            cur.execute("""
                SELECT count(*)
                  FROM pg_proc p
                  JOIN pg_namespace n ON n.oid = p.pronamespace
                  JOIN pg_roles r ON r.oid = p.proowner
                 WHERE n.nspname = 'snarg_control'
                   AND p.proname IN ('issue_tenant_assertion_challenge',
                                     'consume_tenant_assertion_challenge',
                                     'resolve_trusted_tenant_assertion_anchor')
                   AND (NOT p.prosecdef OR r.rolname <> 'snarg_control_owner'
                        OR NOT ('search_path=pg_catalog, snarg_control' = ANY(p.proconfig)))
            """)
            unsafe_definers = cur.fetchone()[0]
            if unsafe_definers:
                raise AssertionError("Challenge SECURITY DEFINER owner/search_path contract failed")

        print(json.dumps({
            "schema": "snarg-pq.gate-a.canonical-schema-contract.v1",
            "database": dbname,
            "postgres_server_version_num": version,
            "canonical_migration_sha256": hashlib.sha256(MIGRATION.read_bytes()).hexdigest(),
            "challenge_fixture_migration_sha256": hashlib.sha256(CHALLENGE_MIGRATION.read_bytes()).hexdigest(),
            "trust_anchor_fixture_migration_sha256": hashlib.sha256(TRUST_ANCHOR_MIGRATION.read_bytes()).hexdigest(),
            "tables_verified": sorted(tables),
            "expected_triggers_verified": sorted(EXPECTED_TRIGGERS),
            "challenge_foreign_keys": challenge_foreign_keys,
            "trust_anchor_external_foreign_keys": trust_anchor_external_foreign_keys,
            "public_table_acl_entries": public_table_acl_entries,
            "public_function_execute_entries": public_function_execute_entries,
            "challenge_definer_contract_failures": unsafe_definers,
            "migration_applied": True,
            "fixture_only": True,
            "gate_a_acceptance": False,
        }, sort_keys=True))
        return 0
    finally:
        conn.rollback()
        conn.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(json.dumps({"status": "FAIL", "error": repr(exc),
                          "fixture_only": True, "gate_a_acceptance": False}), file=sys.stderr)
        raise
