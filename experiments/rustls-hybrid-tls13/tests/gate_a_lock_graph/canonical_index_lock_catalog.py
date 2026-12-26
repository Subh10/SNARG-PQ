#!/usr/bin/env python3
"""Audit canonical authority indexes that can create implicit lock/conflict edges.

Catalog-only diagnostic for disposable PostgreSQL 16/17 CI. It does not run
concurrency schedules and does not claim Gate A acceptance.
"""
from __future__ import annotations

import json
import os
import socket
import sys
from urllib.parse import urlparse

import psycopg2

# (table, index, unique, primary, immediate, valid, ready, key columns, predicate)
EXPECTED_INDEXES = {
    ("tenants", "tenants_pkey", True, True, True, True, True, ("tenant_id",), None),
    ("principals", "principals_pkey", True, True, True, True, True, ("principal_id",), None),
    ("principals", "principals_issuer_subject_key", True, False, True, True, True, ("issuer", "subject"), None),
    ("principals", "principals_principal_id_issuer_subject_key", True, False, True, True, True, ("principal_id", "issuer", "subject"), None),
    ("memberships", "memberships_pkey", True, True, True, True, True, ("membership_id",), None),
    ("memberships", "memberships_tenant_id_membership_id_key", True, False, True, True, True, ("tenant_id", "membership_id"), None),
    ("memberships", "memberships_one_live_episode_uq", True, False, True, True, True, ("tenant_id", "principal_id"), "status = ANY (ARRAY['active'::text, 'suspended'::text])"),
    ("memberships", "memberships_principal_lookup_idx", False, False, True, True, True, ("principal_id", "tenant_id", "status"), None),
    ("tenant_authority_state", "tenant_authority_state_pkey", True, True, True, True, True, ("tenant_id",), None),
    ("catalogue_state", "catalogue_state_pkey", True, True, True, True, True, ("singleton",), None),
    ("roles", "roles_pkey", True, True, True, True, True, ("role_id",), None),
    ("roles", "roles_role_key_key", True, False, True, True, True, ("role_key",), None),
    ("permissions", "permissions_pkey", True, True, True, True, True, ("permission_id",), None),
    ("permissions", "permissions_resource_key_action_key_key", True, False, True, True, True, ("resource_key", "action_key"), None),
    ("role_permissions", "role_permissions_pkey", True, True, True, True, True, ("role_id", "permission_id"), None),
    ("membership_roles", "membership_roles_pkey", True, True, True, True, True, ("tenant_id", "membership_id", "role_id"), None),
    ("authorization_decisions", "authorization_decisions_pkey", True, True, True, True, True, ("decision_id",), None),
    ("authorization_decisions", "authorization_decisions_tenant_time_idx", False, False, True, True, True, ("tenant_id", "decided_at", "decision_id"), None),
    ("authority_audit", "authority_audit_pkey", True, True, True, True, True, ("event_id",), None),
    ("authority_audit", "authority_audit_tenant_time_idx", False, False, True, True, True, ("tenant_id", "occurred_at", "event_id"), None),
    ("authority_audit_outbox", "authority_audit_outbox_pkey", True, True, True, True, True, ("event_id",), None),
    ("authority_audit_outbox", "authority_audit_outbox_pending_idx", False, False, True, True, True, ("queued_at", "event_id"), "exported_at IS NULL"),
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
    conn = psycopg2.connect(dsn, connect_timeout=5, application_name="gate-a-index-lock-catalog")
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT current_setting('server_version_num')::int")
            version = cur.fetchone()[0]
            if not 160000 <= version < 180000:
                raise AssertionError(f"Expected PostgreSQL 16 or 17, got {version}")
            cur.execute("""
                SELECT tbl.relname, idx.relname, am.amname,
                       i.indisunique, i.indisprimary, i.indimmediate,
                       i.indisvalid, i.indisready, i.indislive,
                       ARRAY(
                           SELECT CASE WHEN k.attnum = 0
                                       THEN pg_get_indexdef(i.indexrelid, k.ord::int, true)
                                       ELSE a.attname END
                             FROM unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord)
                             LEFT JOIN pg_attribute a
                               ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                            WHERE k.ord <= i.indnkeyatts
                            ORDER BY k.ord
                       ) AS key_columns,
                       pg_get_expr(i.indpred, i.indrelid, true) AS predicate,
                       pg_get_indexdef(i.indexrelid),
                       i.indnullsnotdistinct,
                       (
                           SELECT bool_and(opc.opcdefault)
                             FROM unnest(i.indclass) WITH ORDINALITY AS oc(opclass_oid, ord)
                             JOIN pg_opclass opc ON opc.oid = oc.opclass_oid
                            WHERE oc.ord <= i.indnkeyatts
                       ) AS all_default_operator_classes,
                       (
                           SELECT bool_and(
                               k.attnum = 0 OR coll.collation_oid = a.attcollation
                           )
                             FROM unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord)
                             JOIN unnest(i.indcollation) WITH ORDINALITY
                                  AS coll(collation_oid, ord) USING (ord)
                             LEFT JOIN pg_attribute a
                               ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                            WHERE k.ord <= i.indnkeyatts
                       ) AS collations_match_columns
                  FROM pg_index i
                  JOIN pg_class tbl ON tbl.oid = i.indrelid
                  JOIN pg_namespace n ON n.oid = tbl.relnamespace
                  JOIN pg_class idx ON idx.oid = i.indexrelid
                  JOIN pg_am am ON am.oid = idx.relam
                 WHERE n.nspname = 'snarg_control'
                 ORDER BY tbl.relname, idx.relname
            """)
            rows = cur.fetchall()
            observed = {
                (table, name, unique, primary, immediate, valid, ready,
                 tuple(columns), predicate)
                for (table, name, _am, unique, primary, immediate, valid,
                     ready, _live, columns, predicate, _definition, _nulls_nd,
                     _default_opclasses, _collations_match) in rows
            }
            missing = sorted(EXPECTED_INDEXES - observed, key=repr)
            unexpected = sorted(observed - EXPECTED_INDEXES, key=repr)
            if missing or unexpected:
                raise AssertionError(
                    f"Canonical index lock/conflict inventory changed: "
                    f"missing={missing}, unexpected={unexpected}"
                )
            non_btree = sorted((row[0], row[1], row[2]) for row in rows if row[2] != "btree")
            non_live = sorted((row[0], row[1]) for row in rows if not row[8])
            nulls_not_distinct = sorted((row[0], row[1]) for row in rows if row[12])
            nondefault_opclasses = sorted((row[0], row[1]) for row in rows if row[13] is not True)
            collation_mismatches = sorted((row[0], row[1]) for row in rows if row[14] is not True)
            if non_btree or non_live or nulls_not_distinct or nondefault_opclasses or collation_mismatches:
                raise AssertionError(
                    "Unexpected index semantics: "
                    f"non_btree={non_btree}, non_live={non_live}, "
                    f"nulls_not_distinct={nulls_not_distinct}, "
                    f"nondefault_opclasses={nondefault_opclasses}, "
                    f"collation_mismatches={collation_mismatches}"
                )
        result = {
            "schema": "snarg-pq.gate-a.index-lock-catalog.v1",
            "database": dbname,
            "postgres_server_version_num": version,
            "index_count": len(rows),
            "indexes": [
                {
                    "table": table, "name": name, "access_method": am,
                    "unique": unique, "primary": primary, "immediate": immediate,
                    "valid": valid, "ready": ready, "live": live,
                    "key_columns": columns, "predicate": predicate,
                    "definition": definition, "nulls_not_distinct": nulls_nd,
                    "all_default_operator_classes": default_opclasses,
                    "collations_match_columns": collations_match,
                }
                for (table, name, am, unique, primary, immediate, valid,
                     ready, live, columns, predicate, definition, nulls_nd,
                     default_opclasses, collations_match) in rows
            ],
            "expected_index_signatures_verified": len(EXPECTED_INDEXES),
            "index_semantics_verified": ["btree", "default_operator_classes", "column_collation_inheritance", "NULLS DISTINCT"],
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
