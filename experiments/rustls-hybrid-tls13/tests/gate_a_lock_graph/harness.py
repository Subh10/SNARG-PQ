#!/usr/bin/env python3
"""Fail-closed preflight and PostgreSQL lock diagnostics for Gate A.

This bootstrap intentionally does not claim to execute identity/authority race
scenarios. Those remain blocked until the reviewed production identity API exists.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

try:
    import psycopg2
except ImportError as exc:
    raise SystemExit("Missing dependency: install psycopg2-binary") from exc

MIGRATION = Path(__file__).resolve().parents[4] / "services/snarg-pq-migrator/migrations/0001_canonical_authority.sql"
ALLOWED_DB_PREFIX = "snarg_gate_a_"


def loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return all(ip.is_loopback for ip in socket.getaddrinfo(host, None))
    except OSError:
        return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dsn", default=os.environ.get("GATE_A_DATABASE_URL"))
    parser.add_argument("--commit", default=os.environ.get("GITHUB_SHA", "unknown"))
    parser.add_argument("--output", default="gate-a-preflight.json")
    args = parser.parse_args()

    if not args.dsn:
        parser.error("--dsn or GATE_A_DATABASE_URL is required")
    parsed = urlparse(args.dsn)
    if parsed.scheme not in ("postgres", "postgresql") or not parsed.hostname:
        raise SystemExit(
            "DSN must be a PostgreSQL URL with an explicit host; libpq keyword DSNs are not accepted"
        )
    host = parsed.hostname
    if not loopback(host):
        raise SystemExit("Refusing non-loopback PostgreSQL host; Gate A harness is disposable-CI-only")

    migration_path = Path(os.environ.get("GATE_A_MIGRATION_PATH", str(MIGRATION)))
    if not migration_path.is_file():
        raise SystemExit(f"Canonical migration not found: {migration_path}")
    migration_sha256 = hashlib.sha256(migration_path.read_bytes()).hexdigest()

    conn = psycopg2.connect(args.dsn, connect_timeout=5)
    try:
        conn.set_session(autocommit=True)
        with conn.cursor() as cur:
            cur.execute("""
                SELECT current_database(), current_user, current_setting('server_version_num')::int,
                       pg_backend_pid(), pg_current_xact_id_if_assigned()::text
            """)
            db, role, version, pid, xid = cur.fetchone()
            if not db.startswith(ALLOWED_DB_PREFIX):
                raise SystemExit(
                    f"Refusing database {db!r}; disposable database name must start with {ALLOWED_DB_PREFIX!r}"
                )
            if version < 160000 or version >= 180000:
                raise SystemExit(f"Unsupported PostgreSQL version_num={version}; expected 16 or 17")

            cur.execute("""
                SELECT locktype, mode, granted, relation::regclass::text,
                       transactionid::text, virtualxid, pid
                  FROM pg_locks
                 WHERE pid = pg_backend_pid()
                 ORDER BY locktype, mode
            """)
            own_locks = [
                {"locktype": row[0], "mode": row[1], "granted": row[2],
                 "relation": row[3], "transactionid": row[4],
                 "virtualxid": row[5], "pid": row[6]}
                for row in cur.fetchall()
            ]
            cur.execute("""
                SELECT pid, usename, application_name, state, wait_event_type,
                       wait_event, backend_xid::text, query
                  FROM pg_stat_activity
                 WHERE datname = current_database()
                 ORDER BY pid
            """)
            activity = [
                {"pid": r[0], "role": r[1], "application_name": r[2],
                 "state": r[3], "wait_event_type": r[4], "wait_event": r[5],
                 "backend_xid": r[6], "query": r[7]}
                for r in cur.fetchall()
            ]

        result = {
            "schema": "snarg-pq.gate-a.preflight.v1",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "commit": args.commit,
            "database": db,
            "role": role,
            "server_version_num": version,
            "backend_pid": pid,
            "top_level_xid": xid,
            "canonical_migration_path": str(migration_path),
            "canonical_migration_sha256": migration_sha256,
            "loopback_only": True,
            "disposable_database_name_guard": True,
            "own_backend_locks": own_locks,
            "database_activity_snapshot": activity,
            "scenario_status": {
                "trust_anchor_revocation": "BLOCKED: production identity schema/API absent",
                "challenge_single_use": "BLOCKED: production identity schema/API absent",
                "principal_revocation": "BLOCKED: controlled authorization API absent",
                "membership_provisioning": "BLOCKED: controlled provisioning API absent",
                "catalogue_mutation": "DIAGNOSTICS_ONLY: lock-order acceptance not implemented",
                "audit_outbox_rollback": "DIAGNOSTICS_ONLY: mutation API acceptance not implemented",
                "backend_lifecycle": "NOT_RUN: separate pool lifecycle suite required"
            },
            "acceptance": False
        }
        Path(args.output).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print(json.dumps({
            "status": "PREFLIGHT_OK_NOT_GATE_A_ACCEPTANCE",
            "database": db,
            "postgresql_major": version // 10000,
            "migration_sha256": migration_sha256,
            "output": args.output,
            "acceptance": False
        }, sort_keys=True))
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
