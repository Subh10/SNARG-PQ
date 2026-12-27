#!/usr/bin/env python3
"""Apply and inspect the canonical authority migration in disposable PG16/17 CI.

This checks schema compatibility and trigger/privilege metadata only. It is not
an identity API, lock-graph race suite, or Gate A acceptance test.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import sys
from pathlib import Path
from urllib.parse import urlparse

import psycopg2
from psycopg2 import sql

MIGRATION = Path(__file__).resolve().parents[4] / "services/snarg-pq-migrator/tests/fixtures/canonical_authority_migrations/0001_canonical_authority.sql"\nCHALLENGE_MIGRATION = Path(__file__).resolve().parents[4] / "services/snarg-pq-migrator/tests/fixtures/canonical_authority_migrations/0002_tenant_assertion_challenges.sql"
EXPECTED_TABLES = {
    "tenants", "principals", "memberships", "tenant_authority_state",
    "catalogue_state", "roles", "permissions", "role_permissions",
    "membership_roles", "authorization_decisions", "authority_audit",
    "authority_audit_outbox",
}
EXPECTED_TRIGGERS = {
    "tenant_epoch_insert", "tenant_epoch_update", "principal_epoch_update",
    "membership_epoch_change", "membership_role_epoch_change",
    "role_catalogue_version", "permission_catalogue_version",
    "role_permission_catalogue_version", "authority_audit_enqueue_outbox",
}


def require_disposable_loopback(dsn: str) -> str:
    parsed = urlparse(dsn)
    if parsed.scheme not in ("postgres", "postgresql") or not parsed.hostname:
        raise SystemExit("GATE_A_DATABASE_URL must be a PostgreSQL URL with an explicit host")
    try:
        addresses = socket.getaddrinfo(parsed.hostname, None)
    except OSError as exc:
        raise SystemExit(f"Cannot resolve database host: {exc}") from exc
    if not addresses or not all(__import__("ipaddress").ip_address(item[4][0]).is_loopback
                                for item in addresses):
        raise SystemExit("Refusing non-loopback PostgreSQL host")
    dbname = parsed.path.lstrip("/")
    if not dbname.startswith("snarg_gate_a_"):
        raise SystemExit("Disposable database name must start with snarg_gate_a_")
    return dbname


def main() -> int:
    dsn = os.environ.get("GATE_A_DATABASE_URL")
    if not dsn:
        raise SystemExit("GATE_A_DATABASE_URL is required")
    dbname = require_disposable_loopback(dsn)
    migration = Path(os.environ.get("GATE_A_MIGRATION_PATH", str(MIGRATION)))
    if not migration.is_file():
        raise SystemExit(f"Canonical migration not found: {migration}")
    sql_text = migration.read_text(encoding="utf-8")
    migration_sha256 = hashlib.sha256(migration.read_bytes()).hexdigest()

    conn = psycopg2.connect(dsn, connect_timeout=5, application_name="gate-a-canonical-schema-contract")
    try:
        conn.autocommit = True
        with conn.cursor() as cur:
            cur.execute("SELECT current_setting('server_version_num')::int")
            version = cur.fetchone()[0]
            if not 160000 <= version < 180000:
                raise AssertionError(f"Expected PostgreSQL 16 or 17, got server_version_num={version}")
            cur.execute("SELECT to_regnamespace('snarg_control')")
            if cur.fetchone()[0] is not None:
                raise AssertionError("Refusing to run: snarg_control already exists in disposable database")
            cur.execute("""
                DO $role$
                BEGIN
                    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'snarg_control_owner') THEN
                        EXECUTE 'CREATE ROLE snarg_control_owner NOLOGIN';
                    END IF;
                END
                $role$;
            """)
            # The migration switches to snarg_control_owner before CREATE SCHEMA.
            # Grant only the database CREATE privilege needed in this disposable
            # test, then revoke it immediately after the migration commits.
            cur.execute(
                sql.SQL("GRANT CREATE ON DATABASE {} TO snarg_control_owner").format(
                    sql.Identifier(dbname)
                )
            )

        conn.autocommit = False
        with conn.cursor() as cur:
            # SET LOCAL ROLE in the migration is scoped to this one transaction.
            cur.execute(sql_text)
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
                 ORDER BY tablename
            """)
            tables = {row[0] for row in cur.fetchall()}
            missing_tables = sorted(EXPECTED_TABLES - tables)
            if missing_tables:
                raise AssertionError(f"Canonical migration missing tables: {missing_tables}")

            cur.execute("""
                SELECT table_name, column_name
                  FROM information_schema.columns
                 WHERE table_schema = 'snarg_control'
            """)
            columns = {(row[0], row[1]) for row in cur.fetchall()}
            required_columns = {
                ("authorization_decisions", "decision_id"),
                ("authorization_decisions", "correlation_id"),
                ("authorization_decisions", "authorization_epoch"),
                ("authorization_decisions", "catalogue_version"),
                ("authority_audit", "correlation_id"),
                ("authority_audit_outbox", "event_payload"),
            }
            missing_columns = sorted(required_columns - columns)
            if missing_columns:
                raise AssertionError(f"Canonical migration missing required columns: {missing_columns}")
            if ("authorization_decisions", "transaction_id") in columns:
                raise AssertionError("Unexpected transaction_id column: review proposal requires xid8 evidence design, not bridge compatibility")

            cur.execute("""
                SELECT t.tgname
                  FROM pg_trigger t
                  JOIN pg_class c ON c.oid = t.tgrelid
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = 'snarg_control' AND NOT t.tgisinternal
                 ORDER BY t.tgname
            """)
            triggers = {row[0] for row in cur.fetchall()}
            missing_triggers = sorted(EXPECTED_TRIGGERS - triggers)
            if missing_triggers:
                raise AssertionError(f"Canonical migration missing expected triggers: {missing_triggers}")

            cur.execute("""
                SELECT count(*)
                  FROM pg_class c
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                  CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) a
                 WHERE n.nspname = 'snarg_control' AND a.grantee = 0
            """)
            public_table_acl_entries = cur.fetchone()[0]
            if public_table_acl_entries:
                raise AssertionError(f"Found PUBLIC table ACL entries: {public_table_acl_entries}")

            cur.execute("""
                SELECT count(*)
                  FROM pg_proc p
                  JOIN pg_namespace n ON n.oid = p.pronamespace
                  CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
                 WHERE n.nspname = 'snarg_control' AND a.grantee = 0 AND a.privilege_type = 'EXECUTE'
            """)
            public_function_execute_entries = cur.fetchone()[0]

        result = {
            "schema": "snarg-pq.gate-a.canonical-schema-contract.v1",
            "database": dbname,
            "postgres_server_version_num": version,
            "canonical_migration_sha256": migration_sha256,\n            "challenge_fixture_migration_sha256": challenge_migration_sha256,
            "tables_verified": sorted(tables),
            "expected_triggers_verified": sorted(EXPECTED_TRIGGERS),
            "transaction_id_absent_as_expected": True,\n            "challenge_digest_only_fixture_present": "tenant_assertion_challenges" in tables,
            "public_table_acl_entries": public_table_acl_entries,
            "public_function_execute_entries": public_function_execute_entries,
            "migration_applied": True,
            "identity_authority_race_acceptance": False,
            "gate_a_acceptance": False,
        }
        print(json.dumps(result, sort_keys=True))
        return 0
    finally:
        conn.rollback()
        conn.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(json.dumps({"status": "FAIL", "error": repr(exc),
                          "gate_a_acceptance": False}), file=sys.stderr)
        raise
