#!/usr/bin/env python3
"""Disposable PG16/17 tests for transaction-scoped challenge fixture semantics.

A challenge is inserted and consumed in one still-open top-level transaction.
Rollback discards it; retries must create fresh nonce material and a new row.
This remains fixture-only, not production Gate A acceptance.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import socket
import sys
import time
from urllib.parse import urlparse

import psycopg2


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


def connect(dsn: str, app: str):
    conn = psycopg2.connect(dsn, connect_timeout=5, application_name=app)
    conn.autocommit = False
    with conn.cursor() as cur:
        cur.execute("SET lock_timeout = '8s'")
        cur.execute("SET statement_timeout = '15s'")
    return conn


def issue(conn, digest: bytes, issuer: str = "https://issuer.example",
          audience: str = "snarg-pq-postgresql"):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT issued_challenge_id, issued_at, expires_at, backend_pid, transaction_id "
            "FROM snarg_control.issue_tenant_assertion_challenge(%s, %s, %s)",
            (digest, issuer, audience),
        )
        return cur.fetchone()


def consume(conn, digest: bytes, issuer: str = "https://issuer.example",
            audience: str = "snarg-pq-postgresql"):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT consumed_challenge_id, backend_pid, transaction_id "
            "FROM snarg_control.consume_tenant_assertion_challenge(%s, %s, %s)",
            (digest, issuer, audience),
        )
        return cur.fetchone()


def expect_sqlstate(fn, expected: str):
    try:
        fn()
    except psycopg2.Error as exc:
        if exc.pgcode != expected:
            raise AssertionError(f"Expected SQLSTATE {expected}, got {exc.pgcode}") from exc
    else:
        raise AssertionError(f"Expected SQLSTATE {expected}, operation succeeded")


def main() -> int:
    dsn = os.environ.get("GATE_A_DATABASE_URL")
    if not dsn:
        raise SystemExit("GATE_A_DATABASE_URL is required")
    dbname = validate_dsn(dsn)
    conn = connect(dsn, "gate-a-transaction-scoped-challenge")
    results = []
    try:
        with conn.cursor() as cur:
            cur.execute("SHOW server_version_num")
            version = int(cur.fetchone()[0])
            if not 160000 <= version < 180000:
                raise AssertionError(f"Expected PostgreSQL 16 or 17, got {version}")
            cur.execute("""
                SELECT column_name FROM information_schema.columns
                 WHERE table_schema = 'snarg_control'
                   AND table_name = 'tenant_assertion_challenges'
            """)
            columns = {row[0] for row in cur.fetchall()}
            required = {"nonce_sha256", "issued_backend_pid", "issued_transaction_id"}
            if not required.issubset(columns) or any(
                name in columns for name in ("raw_nonce", "nonce_bytes", "challenge_value")
            ):
                raise AssertionError(f"Challenge schema does not satisfy transaction binding: {columns}")
            cur.execute("""
                SELECT count(*) FROM pg_proc p
                JOIN pg_namespace n ON n.oid = p.pronamespace
                CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
                WHERE n.nspname = 'snarg_control'
                  AND p.proname IN ('issue_tenant_assertion_challenge',
                                    'consume_tenant_assertion_challenge')
                  AND a.grantee = 0 AND a.privilege_type = 'EXECUTE'
            """)
            if cur.fetchone()[0] != 0:
                raise AssertionError("Challenge functions unexpectedly executable by PUBLIC")
        conn.commit()

        # Issue and consume without committing: both must report the exact
        # database-derived PID and xid8 of this one top-level transaction.
        raw = os.urandom(32)
        digest = hashlib.sha256(raw).digest()
        challenge_id, issued_at, expires_at, issue_pid, issue_xid = issue(conn, digest)
        with conn.cursor() as cur:
            cur.execute("SELECT pg_backend_pid(), pg_current_xact_id()::text")
            actual_pid, actual_xid = cur.fetchone()
        if (issue_pid, issue_xid) != (actual_pid, actual_xid):
            raise AssertionError("Issuance context was not derived from the live transaction")
        if (expires_at - issued_at).total_seconds() != 60:
            raise AssertionError("Challenge TTL must be exactly 60 seconds")
        result = consume(conn, digest)
        if result != (challenge_id, actual_pid, actual_xid):
            raise AssertionError(f"Consumption context mismatch: {result!r}")
        conn.commit()
        results.append({"test": "issue and consume share DB-derived backend PID/xid8",
                        "result": "PASS", "challenge_id": challenge_id})

        expect_sqlstate(lambda: consume(conn, digest), "P0002")
        conn.rollback()
        results.append({"test": "committed challenge replay rejected", "result": "PASS"})

        # A challenge cannot be used from another top-level transaction. Since
        # issuance is uncommitted, another backend cannot see its row; this
        # direct same-backend next-transaction check exercises xid mismatch.
        raw2 = os.urandom(32)
        digest2 = hashlib.sha256(raw2).digest()
        challenge2, _, _, _, _ = issue(conn, digest2)
        conn.commit()
        expect_sqlstate(lambda: consume(conn, digest2), "28000")
        conn.rollback()
        with conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM snarg_control.tenant_assertion_challenges WHERE challenge_id = %s",
                        (challenge2,))
            if cur.fetchone()[0] != 1:
                raise AssertionError("Cross-transaction attempt unexpectedly removed challenge evidence")
        conn.commit()
        results.append({"test": "cross-transaction consumption rejected", "result": "PASS"})

        # Rollback removes the issued row. Retry must use fresh nonce/digest and
        # a new transaction context; it cannot resurrect the first challenge.
        raw3 = os.urandom(32)
        digest3 = hashlib.sha256(raw3).digest()
        abandoned_id, _, _, _, _ = issue(conn, digest3)
        conn.rollback()
        with conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM snarg_control.tenant_assertion_challenges WHERE challenge_id = %s",
                        (abandoned_id,))
            if cur.fetchone()[0] != 0:
                raise AssertionError("Rolled-back issuance left a challenge row")
        conn.commit()
        raw4 = os.urandom(32)
        digest4 = hashlib.sha256(raw4).digest()
        retry_id, _, _, retry_pid, retry_xid = issue(conn, digest4)
        with conn.cursor() as cur:
            cur.execute("SELECT pg_backend_pid(), pg_current_xact_id()::text")
            fresh_pid, fresh_xid = cur.fetchone()
        if retry_id == abandoned_id or (retry_pid, retry_xid) != (fresh_pid, fresh_xid):
            raise AssertionError("Retry did not establish fresh challenge transaction context")
        consume(conn, digest4)
        conn.commit()
        results.append({"test": "rollback discards challenge; retry issues fresh challenge",
                        "result": "PASS", "abandoned_challenge_id": abandoned_id,
                        "retry_challenge_id": retry_id})

        # Expiry is checked with database time when the row is consumed.
        raw5 = os.urandom(32)
        digest5 = hashlib.sha256(raw5).digest()
        expired_id, _, _, _, _ = issue(conn, digest5)
        with conn.cursor() as cur:
            # Disposable-fixture-only time control. The lifecycle guard keeps
            # expiry immutable during normal operation; disable it only around
            # this synthetic expiry setup, then restore it before consumption.
            cur.execute("ALTER TABLE snarg_control.tenant_assertion_challenges DISABLE TRIGGER USER")
            cur.execute("""
                UPDATE snarg_control.tenant_assertion_challenges
                   SET expires_at = clock_timestamp() + interval '100 milliseconds'
                 WHERE challenge_id = %s
            """, (expired_id,))
            cur.execute("ALTER TABLE snarg_control.tenant_assertion_challenges ENABLE TRIGGER USER")
        time.sleep(0.2)
        expect_sqlstate(lambda: consume(conn, digest5), "22023")
        conn.rollback()
        results.append({"test": "expiry checked against DB time at consumption",
                        "result": "PASS"})

        print(json.dumps({"schema": "snarg-pq.gate-a.transaction-scoped-challenge.v1",
                          "database": dbname, "tests": results,
                          "fixture_only": True, "production_api_tested": False,
                          "gate_a_acceptance": False}, sort_keys=True))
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
