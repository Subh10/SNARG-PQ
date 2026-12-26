#!/usr/bin/env python3
"""Inspect canonical-schema trigger and FK lock edges in disposable PG16/17 CI.

This is catalog evidence only. It does not run concurrent schedules or claim
Gate A acceptance.
"""
from __future__ import annotations

import json
import os
import socket
import sys
from urllib.parse import urlparse

import psycopg2

EXPECTED_TRIGGER_FUNCTIONS = {
    "tenant_epoch_insert": ("tenants", "bump_tenant_epoch", "tenant_authority_state"),
    "tenant_epoch_update": ("tenants", "bump_tenant_epoch", "tenant_authority_state"),
    "principal_epoch_update": ("principals", "bump_tenant_epoch", "tenant_authority_state"),
    "membership_epoch_change": ("memberships", "bump_tenant_epoch", "tenant_authority_state"),
    "membership_role_epoch_change": ("membership_roles", "bump_tenant_epoch", "tenant_authority_state"),
    "role_catalogue_version": ("roles", "bump_catalogue_version", "catalogue_state"),
    "permission_catalogue_version": ("permissions", "bump_catalogue_version", "catalogue_state"),
    "role_permission_catalogue_version": ("role_permissions", "bump_catalogue_version", "catalogue_state"),
    "authority_audit_enqueue_outbox": ("authority_audit", "enqueue_authority_audit_outbox", "authority_audit_outbox"),

    # Reviewed lifecycle and append-only guards: these constrain source-row
    # mutation and do not write additional relations or add lock-graph edges.
    "tenant_lifecycle_guard": ("tenants", "guard_tenant_lifecycle", ""),
    "principal_lifecycle_guard": ("principals", "guard_principal_lifecycle", ""),
    "membership_lifecycle_guard": ("memberships", "guard_membership_lifecycle", ""),
    "membership_role_binding_guard": ("membership_roles", "guard_membership_role_binding", ""),
    "authority_audit_no_row_mutation": ("authority_audit", "reject_audit_mutation", ""),
    "authority_audit_no_truncate": ("authority_audit", "reject_audit_mutation", ""),
    "authorization_decisions_no_row_mutation": ("authorization_decisions", "reject_audit_mutation", ""),
    "authorization_decisions_no_truncate": ("authorization_decisions", "reject_audit_mutation", ""),
}
# Exact FK lock-edge inventory. Each entry records child/parent columns,
# ON UPDATE/DELETE action codes, match mode, deferrability, initial mode,
# and validation state. PostgreSQL action code "r" means RESTRICT; "s" is
# MATCH SIMPLE. These FKs are intentionally non-deferrable and validated.
EXPECTED_FK_SIGNATURES = {
    ("memberships", "tenants", ("tenant_id",), ("tenant_id",), "r", "r", "s", False, False, True),
    ("memberships", "principals", ("principal_id",), ("principal_id",), "r", "r", "s", False, False, True),
    ("membership_roles", "roles", ("role_id",), ("role_id",), "r", "r", "s", False, False, True),
    ("membership_roles", "memberships", ("tenant_id", "membership_id"), ("tenant_id", "membership_id"), "r", "r", "s", False, False, True),
    ("membership_roles", "principals", ("grantor_principal_id",), ("principal_id",), "r", "r", "s", False, False, True),
    ("authorization_decisions", "tenants", ("tenant_id",), ("tenant_id",), "r", "r", "s", False, False, True),
    ("authorization_decisions", "principals", ("principal_id",), ("principal_id",), "r", "r", "s", False, False, True),
    ("authorization_decisions", "memberships", ("tenant_id", "membership_id"), ("tenant_id", "membership_id"), "r", "r", "s", False, False, True),
    ("authority_audit", "tenants", ("tenant_id",), ("tenant_id",), "r", "r", "s", False, False, True),
    ("authority_audit_outbox", "authority_audit", ("event_id",), ("event_id",), "r", "r", "s", False, False, True),
    ("role_permissions", "roles", ("role_id",), ("role_id",), "r", "r", "s", False, False, True),
    ("role_permissions", "permissions", ("permission_id",), ("permission_id",), "r", "r", "s", False, False, True),
    ("tenant_authority_state", "tenants", ("tenant_id",), ("tenant_id",), "r", "r", "s", False, False, True),
}


def validate_target(dsn: str) -> str:
    parsed = urlparse(dsn)
    if parsed.scheme not in ("postgres", "postgresql") or not parsed.hostname:
        raise SystemExit("GATE_A_DATABASE_URL must be a PostgreSQL URL with an explicit host")
    try:
        addresses = socket.getaddrinfo(parsed.hostname, None)
    except OSError as exc:
        raise SystemExit(f"Cannot resolve database host: {exc}") from exc
    import ipaddress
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
    dbname = validate_target(dsn)
    conn = psycopg2.connect(dsn, connect_timeout=5, application_name="gate-a-lock-graph-catalog")
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT current_setting('server_version_num')::int")
            version = cur.fetchone()[0]
            if not 160000 <= version < 180000:
                raise AssertionError(f"Expected PostgreSQL 16 or 17, got {version}")

            cur.execute("""
                SELECT t.tgname, c.relname, p.proname,
                       pg_get_triggerdef(t.oid, true),
                       pg_get_functiondef(p.oid)
                  FROM pg_trigger t
                  JOIN pg_class c ON c.oid = t.tgrelid
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                  JOIN pg_proc p ON p.oid = t.tgfoid
                 WHERE n.nspname = 'snarg_control' AND NOT t.tgisinternal
                 ORDER BY t.tgname
            """)
            trigger_rows = cur.fetchall()
            observed = {}
            for name, table, function, trigger_def, function_def in trigger_rows:
                observed[name] = {
                    "table": table,
                    "function": function,
                    "trigger_definition": trigger_def,
                    "function_mentions_expected_target": False,
                }
                expected = EXPECTED_TRIGGER_FUNCTIONS.get(name)
                if expected:
                    expected_table, expected_function, target = expected
                    if (table, function) != (expected_table, expected_function):
                        raise AssertionError(
                            f"{name} attached to {table}/{function}, expected {expected_table}/{expected_function}"
                        )
                    if target and target not in function_def:
                        raise AssertionError(f"{name} function no longer references expected target {target}")
                    observed[name]["function_mentions_expected_target"] = bool(target)

            missing_triggers = sorted(set(EXPECTED_TRIGGER_FUNCTIONS) - set(observed))
            if missing_triggers:
                raise AssertionError(f"Missing canonical lock-relevant triggers: {missing_triggers}")

            # Any additional user-defined trigger can introduce an implicit lock edge.
            # Require an explicit review and update to this allowlist before accepting it.
            unexpected_triggers = sorted(set(observed) - set(EXPECTED_TRIGGER_FUNCTIONS))
            if unexpected_triggers:
                raise AssertionError(
                    f"Unreviewed canonical-schema triggers alter the lock graph: {unexpected_triggers}"
                )

            cur.execute("""
                SELECT child.relname, parent.relname, con.conname,
                       ARRAY(
                           SELECT att.attname
                             FROM unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                             JOIN pg_attribute att
                               ON att.attrelid = con.conrelid AND att.attnum = k.attnum
                            ORDER BY k.ord
                       ) AS child_columns,
                       ARRAY(
                           SELECT att.attname
                             FROM unnest(con.confkey) WITH ORDINALITY AS k(attnum, ord)
                             JOIN pg_attribute att
                               ON att.attrelid = con.confrelid AND att.attnum = k.attnum
                            ORDER BY k.ord
                       ) AS parent_columns,
                       con.confupdtype, con.confdeltype, con.confmatchtype,
                       con.condeferrable, con.condeferred, con.convalidated,
                       pg_get_constraintdef(con.oid, true)
                  FROM pg_constraint con
                  JOIN pg_class child ON child.oid = con.conrelid
                  JOIN pg_namespace n ON n.oid = child.relnamespace
                  JOIN pg_class parent ON parent.oid = con.confrelid
                 WHERE n.nspname = 'snarg_control' AND con.contype = 'f'
                 ORDER BY child.relname, parent.relname, con.conname
            """)
            fk_rows = cur.fetchall()
            observed_signatures = {
                (child, parent, tuple(child_cols), tuple(parent_cols),
                 update_action, delete_action, match_type, deferrable, initially_deferred, validated)
                for (child, parent, _name, child_cols, parent_cols, update_action,
                     delete_action, match_type, deferrable, initially_deferred, validated, _definition)
                in fk_rows
            }
            missing_fks = sorted(EXPECTED_FK_SIGNATURES - observed_signatures)
            unexpected_fks = sorted(observed_signatures - EXPECTED_FK_SIGNATURES)
            if missing_fks or unexpected_fks:
                raise AssertionError(
                    f"Canonical FK lock graph changed: missing={missing_fks}, "
                    f"unexpected={unexpected_fks}"
                )

            cur.execute("""
                SELECT count(*)
                  FROM pg_proc p
                  JOIN pg_namespace n ON n.oid = p.pronamespace
                 WHERE n.nspname = 'snarg_control'
                   AND p.prosecdef
                   AND p.proname IN ('bump_tenant_epoch', 'bump_catalogue_version',
                                     'enqueue_authority_audit_outbox')
            """)
            security_definer_trigger_functions = cur.fetchone()[0]

        result = {
            "schema": "snarg-pq.gate-a.canonical-lock-graph-catalog.v1",
            "database": dbname,
            "postgres_server_version_num": version,
            "trigger_count": len(observed),
            "lock_relevant_triggers": observed,
            "foreign_key_edges": [
                {
                    "child": child, "parent": parent, "constraint": name,
                    "child_columns": child_cols, "parent_columns": parent_cols,
                    "on_update": update_action, "on_delete": delete_action,
                    "match_type": match_type, "deferrable": deferrable,
                    "initially_deferred": initially_deferred, "validated": validated,
                    "definition": definition,
                }
                for (child, parent, name, child_cols, parent_cols, update_action,
                     delete_action, match_type, deferrable, initially_deferred,
                     validated, definition) in fk_rows
            ],
            "expected_fk_signatures_verified": len(EXPECTED_FK_SIGNATURES),
            "security_definer_trigger_function_count": security_definer_trigger_functions,
            "catalog_diagnostics_only": True,
            "concurrency_scenarios_run": False,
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
