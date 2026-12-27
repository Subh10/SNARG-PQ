#!/usr/bin/env python3
"""Disposable PG16/17 tests for the preparatory challenge SQL fixture.

This exercises database state mechanics only. It is not production Gate A
acceptance: no trusted-anchor verification, authenticated issuance, runtime
EXECUTE grant, tenant authorization, or protected business operation is wired.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import queue
import socket
import sys
import threading
import time
import uuid
from urllib.parse import urlparse

import psycopg2


def validate_dsn(dsn: str) -> int:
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
            "SELECT issued_challenge_id, issued_at, expires_at "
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


def wait_until_blocked(dsn: str, waiter_pid: int, blocker_pid: int) -> dict:
    monitor = psycopg2.connect(dsn, connect_timeout=5, application_name="gate-a-challenge-lock-monitor")
    monitor.autocommit = True
    deadline = time.monotonic() + 8
    last = None
    try:
        while time.monotonic() < deadline:
            with monitor.cursor() as cur:
                cur.execute(
                    "SELECT pg_blocking_pids(%s), wait_event_type "
                    "FROM pg_stat_activity WHERE pid = %s",
                    (waiter_pid, waiter_pid),
                )
                last = cur.fetchone()
            if last and blocker_pid in (last[0] or []) and last[1] == "Lock":
                return {"waiter_pid": waiter_pid, "blocker_pid": blocker_pid,
                        "blocking_pids": last[0], "observed": True}
            time.sleep(0.05)
    finally:
        monitor.close()
    raise AssertionError(f"Challenge consumer did not block on winner; last={last!r}")


def run_single_use_and_binding_checks(dsn: str) -> list[dict]:
    results = []
    conn = connect(dsn, "gate-a-challenge-basic")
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
            if "nonce_sha256" not in columns or any(
                name in columns for name in ("raw_nonce", "nonce_bytes", "challenge_value")
            ):
                raise AssertionError(f"Challenge table does not satisfy digest-only storage: {columns}")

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

            cur.execute("""
                SELECT count(*) FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) a
                WHERE n.nspname = 'snarg_control'
                  AND c.relname = 'tenant_assertion_challenges'
                  AND a.grantee = 0
            """)
            if cur.fetchone()[0] != 0:
                raise AssertionError("Challenge table unexpectedly has PUBLIC privileges")

            cur.execute("""
                SELECT count(*) FROM pg_constraint
                 WHERE conrelid = 'snarg_control.tenant_assertion_challenges'::regclass
                   AND contype = 'f'
            """)
            if cur.fetchone()[0] != 0:
                raise AssertionError("Challenge fixture unexpectedly has foreign-key edges")
        conn.commit()

        raw = os.urandom(32)
        digest = hashlib.sha256(raw).digest()
        challenge_id, issued_at, expires_at = issue(conn, digest)
        ttl = (expires_at - issued_at).total_seconds()
        if ttl != 60:
            raise AssertionError(f"Expected fixed 60-second TTL, got {ttl}")
        conn.commit()
        results.append({"test": "digest-only storage, private ACLs, isolated relation, fixed TTL",
                        "result": "PASS", "ttl_seconds": ttl})

        # The caller must present exact issuer/audience context. A mismatch does
        # not consume the challenge; the correct tuple can still consume it.
        try:
            consume(conn, digest, issuer="https://wrong.example")
            raise AssertionError("Wrong issuer unexpectedly consumed a challenge")
        except psycopg2.Error as exc:
            if exc.pgcode != "P0002":
                raise
            conn.rollback()
        result = consume(conn, digest)
        with conn.cursor() as cur:
            cur.execute("SELECT pg_backend_pid(), pg_current_xact_id()::text")
            actual_pid, actual_xid = cur.fetchone()
            cur.execute("""
                SELECT state, consumed_backend_pid, consumed_transaction_id::text
                  FROM snarg_control.tenant_assertion_challenges
                 WHERE challenge_id = %s
            """, (challenge_id,))
            state, stored_pid, stored_xid = cur.fetchone()
        if result[1] != actual_pid or result[2] != actual_xid:
            raise AssertionError("Returned backend/xid was not derived from the consuming transaction")
        if state != "consumed" or stored_pid != actual_pid or stored_xid != actual_xid:
            raise AssertionError("Persisted backend/xid does not match consuming transaction")
        conn.commit()
        results.append({"test": "issuer/audience match and database-derived backend/xid binding",
                        "result": "PASS", "challenge_id": challenge_id})

        try:
            consume(conn, digest)
            raise AssertionError("Committed challenge replay unexpectedly succeeded")
        except psycopg2.Error as exc:
            if exc.pgcode != "55000":
                raise
            conn.rollback()
        results.append({"test": "committed challenge replay rejected", "result": "PASS"})

        # Force a duplicate digest through the SQL API and require the unique
        # constraint to reject it. The original remains consumed.
        try:
            issue(conn, digest)
            raise AssertionError("Duplicate challenge digest unexpectedly issued")
        except psycopg2.Error as exc:
            if exc.pgcode != "23505":
                raise
            conn.rollback()
        results.append({"test": "duplicate challenge digest rejected", "result": "PASS"})

        # Rollback of the consuming top-level transaction must restore pending.
        raw2 = os.urandom(32)
        digest2 = hashlib.sha256(raw2).digest()
        challenge2, _, _ = issue(conn, digest2)
        conn.commit()
        consume(conn, digest2)
        conn.rollback()
        consume(conn, digest2)
        conn.commit()
        with conn.cursor() as cur:
            cur.execute("SELECT state FROM snarg_control.tenant_assertion_challenges WHERE challenge_id = %s",
                        (challenge2,))
            if cur.fetchone()[0] != "consumed":
                raise AssertionError("Challenge did not remain consumed after successful retry")
        conn.commit()
        results.append({"test": "transaction rollback restores pending challenge for retry",
                        "result": "PASS", "challenge_id": challenge2})
    finally:
        conn.rollback()
        conn.close()
    return results


def run_concurrent_race(dsn: str, rollback_winner: bool) -> dict:
    issuer = "https://issuer.example"
    audience = "snarg-pq-postgresql"
    digest = hashlib.sha256(os.urandom(32)).digest()
    setup = connect(dsn, "gate-a-challenge-race-setup")
    challenge_id, _, _ = issue(setup, digest, issuer, audience)
    setup.commit()
    setup.close()

    winner = connect(dsn, "gate-a-challenge-race-winner")
    winner_result = consume(winner, digest, issuer, audience)
    winner_pid = winner.get_backend_pid()

    pid_queue: queue.Queue[int] = queue.Queue()
    outcome: queue.Queue = queue.Queue()
    finished = threading.Event()

    def loser_attempt():
        loser = connect(dsn, "gate-a-challenge-race-loser")
        try:
            pid_queue.put(loser.get_backend_pid())
            value = consume(loser, digest, issuer, audience)
            loser.commit()
            outcome.put(("success", value))
        except psycopg2.Error as exc:
            loser.rollback()
            outcome.put(("error", exc.pgcode))
        finally:
            loser.close()
            finished.set()

    thread = threading.Thread(target=loser_attempt, daemon=True)
    thread.start()
    try:
        loser_pid = pid_queue.get(timeout=5)
        observed = wait_until_blocked(dsn, loser_pid, winner_pid)
        if rollback_winner:
            winner.rollback()
        else:
            winner.commit()
        if not finished.wait(10):
            raise AssertionError("Waiting challenge consumer did not finish after winner resolution")
        thread.join(timeout=1)
        loser_result = outcome.get_nowait()
        if rollback_winner:
            if loser_result[0] != "success":
                raise AssertionError(f"Retry did not consume after rollback: {loser_result!r}")
            expected = "retry_succeeded_after_rollback"
        else:
            if loser_result != ("error", "55000"):
                raise AssertionError(f"Replay did not fail closed after winner commit: {loser_result!r}")
            expected = "second_consumer_rejected_after_commit"

        check = connect(dsn, "gate-a-challenge-race-check")
        try:
            with check.cursor() as cur:
                cur.execute("""
                    SELECT state, consumed_backend_pid, consumed_transaction_id::text
                      FROM snarg_control.tenant_assertion_challenges
                     WHERE challenge_id = %s
                """, (challenge_id,))
                row = cur.fetchone()
            check.commit()
        finally:
            check.close()
        if row[0] != "consumed":
            raise AssertionError(f"Challenge did not end consumed: {row!r}")
        if not rollback_winner and row[1] != winner_result[1]:
            raise AssertionError("Committed winner was not the recorded consumer")
        return {"test": "concurrent single-use challenge race", "result": "PASS",
                "outcome": expected, "winner_pid": winner_pid,
                "loser_pid": loser_pid, "lock_wait_observed": observed["observed"]}
    finally:
        if winner.status != psycopg2.extensions.STATUS_READY:
            winner.rollback()
        winner.close()
        if thread.is_alive():
            thread.join(timeout=1)


def run_expiry_after_lock_wait(dsn: str) -> dict:
    digest = hashlib.sha256(os.urandom(32)).digest()
    setup = connect(dsn, "gate-a-challenge-expiry-setup")
    challenge_id, _, _ = issue(setup, digest)
    setup.commit()
    setup.close()

    holder = connect(dsn, "gate-a-challenge-expiry-lock-holder")
    with holder.cursor() as cur:
        cur.execute("""
            SELECT challenge_id FROM snarg_control.tenant_assertion_challenges
             WHERE challenge_id = %s FOR UPDATE
        """, (challenge_id,))
        if cur.fetchone() is None:
            raise AssertionError("Expiry test challenge missing")
        # Disposable-fixture-only time control: temporarily disable lifecycle
        # triggers to model a challenge expiring while a verifier waits on its row.
        cur.execute("ALTER TABLE snarg_control.tenant_assertion_challenges DISABLE TRIGGER USER")
        cur.execute("""
            UPDATE snarg_control.tenant_assertion_challenges
               SET expires_at = clock_timestamp() + interval '1 second'
             WHERE challenge_id = %s
        """, (challenge_id,))
        cur.execute("ALTER TABLE snarg_control.tenant_assertion_challenges ENABLE TRIGGER USER")
    holder_pid = holder.get_backend_pid()

    pid_queue: queue.Queue[int] = queue.Queue()
    outcome: queue.Queue = queue.Queue()
    finished = threading.Event()

    def consume_after_wait():
        waiter = connect(dsn, "gate-a-challenge-expiry-waiter")
        try:
            pid_queue.put(waiter.get_backend_pid())
            consume(waiter, digest)
            waiter.commit()
            outcome.put(("success", None))
        except psycopg2.Error as exc:
            waiter.rollback()
            outcome.put(("error", exc.pgcode))
        finally:
            waiter.close()
            finished.set()

    thread = threading.Thread(target=consume_after_wait, daemon=True)
    thread.start()
    try:
        waiter_pid = pid_queue.get(timeout=5)
        observed = wait_until_blocked(dsn, waiter_pid, holder_pid)
        time.sleep(1.2)
        holder.commit()
        if not finished.wait(10):
            raise AssertionError("Expiry waiter did not finish after lock release")
        thread.join(timeout=1)
        result = outcome.get_nowait()
        if result != ("error", "22023"):
            raise AssertionError(f"Challenge expiring during lock wait was not rejected: {result!r}")
        return {"test": "expiry evaluated after challenge row lock wait",
                "result": "PASS", "lock_wait_observed": observed["observed"],
                "sqlstate": result[1]}
    finally:
        if holder.status != psycopg2.extensions.STATUS_READY:
            holder.rollback()
        holder.close()
        if thread.is_alive():
            thread.join(timeout=1)


def main() -> int:
    dsn = os.environ.get("GATE_A_DATABASE_URL")
    if not dsn:
        raise SystemExit("GATE_A_DATABASE_URL is required")
    dbname = validate_dsn(dsn)
    results = run_single_use_and_binding_checks(dsn)
    results.append(run_concurrent_race(dsn, rollback_winner=False))
    results.append(run_concurrent_race(dsn, rollback_winner=True))
    results.append(run_expiry_after_lock_wait(dsn))
    print(json.dumps({
        "schema": "snarg-pq.gate-a.challenge-database-primitives.v1",
        "database": dbname,
        "tests": results,
        "fixture_only": True,
        "production_api_tested": False,
        "gate_a_acceptance": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(json.dumps({"status": "FAIL", "error": repr(exc),
                          "fixture_only": True, "gate_a_acceptance": False}), file=sys.stderr)
        raise
