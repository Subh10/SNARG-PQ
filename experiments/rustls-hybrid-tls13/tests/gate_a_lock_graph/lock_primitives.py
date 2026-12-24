#!/usr/bin/env python3
"""Disposable PostgreSQL row-lock primitive tests; not Gate A identity acceptance."""
from __future__ import annotations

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
from psycopg2 import sql


def require_disposable_loopback(dsn: str) -> tuple[str, str]:
    parsed = urlparse(dsn)
    if parsed.scheme not in ("postgres", "postgresql") or not parsed.hostname:
        raise SystemExit("GATE_A_DATABASE_URL must be a PostgreSQL URL with an explicit host")
    try:
        addresses = socket.getaddrinfo(parsed.hostname, None)
    except OSError as exc:
        raise SystemExit(f"Cannot resolve database host: {exc}") from exc
    if not addresses or not all(socket.AddressFamily(item[0]) in (socket.AF_INET, socket.AF_INET6)
                                and __import__("ipaddress").ip_address(item[4][0]).is_loopback
                                for item in addresses):
        raise SystemExit("Refusing non-loopback database host")
    dbname = parsed.path.lstrip("/")
    if not dbname.startswith("snarg_gate_a_"):
        raise SystemExit("Disposable database name must start with snarg_gate_a_")
    return parsed.hostname, dbname


def connect(dsn: str, app: str):
    conn = psycopg2.connect(dsn, connect_timeout=5, application_name=app)
    conn.autocommit = False
    with conn.cursor() as cur:
        cur.execute("SET lock_timeout = '8s'")
        cur.execute("SET statement_timeout = '12s'")
    return conn


def wait_for_blocker(dsn: str, waiter_pid: int, blocker_pid: int, timeout: float = 8.0) -> dict:
    monitor = psycopg2.connect(dsn, connect_timeout=5, application_name="gate-a-lock-monitor")
    monitor.autocommit = True
    deadline = time.monotonic() + timeout
    last = None
    try:
        while time.monotonic() < deadline:
            with monitor.cursor() as cur:
                cur.execute(
                    "SELECT pg_blocking_pids(%s), wait_event_type, wait_event "
                    "FROM pg_stat_activity WHERE pid = %s",
                    (waiter_pid, waiter_pid),
                )
                last = cur.fetchone()
            if last and blocker_pid in (last[0] or []) and last[1] == "Lock":
                return {"waiter_pid": waiter_pid, "blocker_pid": blocker_pid,
                        "blocking_pids": last[0], "wait_event_type": last[1],
                        "wait_event": last[2], "observed": True}
            time.sleep(0.05)
    finally:
        monitor.close()
    raise AssertionError(f"Expected lock blocker not observed; last activity snapshot={last!r}")


def run_blocking_share_test(dsn: str, table: sql.Composed) -> dict:
    holder = connect(dsn, "gate-a-share-holder")
    worker_pid = queue.Queue()
    finished = threading.Event()
    errors: queue.Queue = queue.Queue()

    with holder.cursor() as cur:
        cur.execute(sql.SQL("SELECT id FROM {} WHERE id = 1 FOR SHARE").format(table))
    holder_pid = holder.get_backend_pid()

    def update():
        conn = connect(dsn, "gate-a-share-waiter")
        try:
            worker_pid.put(conn.get_backend_pid())
            with conn.cursor() as cur:
                cur.execute(sql.SQL("UPDATE {} SET value = value + 1 WHERE id = 1").format(table))
            conn.commit()
        except Exception as exc:
            conn.rollback()
            errors.put(repr(exc))
        finally:
            conn.close()
            finished.set()

    thread = threading.Thread(target=update, daemon=True)
    thread.start()
    try:
        pid = worker_pid.get(timeout=5)
        observed = wait_for_blocker(dsn, pid, holder_pid)
        holder.commit()
        if not finished.wait(8):
            raise AssertionError("UPDATE did not finish after the FOR SHARE holder committed")
        thread.join(timeout=1)
        if not errors.empty():
            raise AssertionError(errors.get())
        return {"test": "FOR SHARE blocks non-key UPDATE", "result": "PASS",
                "lock_wait": observed, "holder_pid": holder_pid}
    finally:
        if holder.status != psycopg2.extensions.STATUS_READY:
            holder.rollback()
        holder.close()
        if thread.is_alive():
            thread.join(timeout=1)


def run_key_share_compatibility_test(dsn: str, table: sql.Composed) -> dict:
    holder = connect(dsn, "gate-a-key-share-holder")
    worker_pid = queue.Queue()
    finished = threading.Event()
    errors: queue.Queue = queue.Queue()
    with holder.cursor() as cur:
        cur.execute(sql.SQL("SELECT id FROM {} WHERE id = 1 FOR KEY SHARE").format(table))
    holder_pid = holder.get_backend_pid()

    def update():
        conn = connect(dsn, "gate-a-key-share-updater")
        try:
            worker_pid.put(conn.get_backend_pid())
            with conn.cursor() as cur:
                cur.execute(sql.SQL("UPDATE {} SET value = value + 1 WHERE id = 1").format(table))
            conn.commit()
        except Exception as exc:
            conn.rollback()
            errors.put(repr(exc))
        finally:
            conn.close()
            finished.set()

    thread = threading.Thread(target=update, daemon=True)
    thread.start()
    try:
        pid = worker_pid.get(timeout=5)
        if not finished.wait(5):
            raise AssertionError("Non-key UPDATE unexpectedly blocked behind FOR KEY SHARE")
        thread.join(timeout=1)
        if not errors.empty():
            raise AssertionError(errors.get())
        return {"test": "FOR KEY SHARE is compatible with non-key UPDATE",
                "result": "PASS", "holder_pid": holder_pid, "updater_pid": pid,
                "update_completed_before_holder_release": True}
    finally:
        holder.commit()
        holder.close()
        if thread.is_alive():
            thread.join(timeout=1)




def run_verifier_first_test(dsn: str, table: sql.Composed) -> dict:
    verifier = connect(dsn, "gate-a-verifier-winner")
    revoker_pid = queue.Queue()
    finished = threading.Event()
    errors: queue.Queue = queue.Queue()
    with verifier.cursor() as cur:
        cur.execute(sql.SQL("SELECT status FROM {} WHERE id = 1 FOR SHARE").format(table))
        initial_status = cur.fetchone()[0]
    if initial_status != "active":
        verifier.close()
        raise AssertionError(f"Expected active trust anchor before verifier-first test, got {initial_status!r}")
    verifier_pid = verifier.get_backend_pid()

    def revoke():
        conn = connect(dsn, "gate-a-revocation-after-verifier")
        try:
            revoker_pid.put(conn.get_backend_pid())
            with conn.cursor() as cur:
                cur.execute(sql.SQL("UPDATE {} SET status = 'revoked' WHERE id = 1").format(table))
            conn.commit()
        except Exception as exc:
            conn.rollback()
            errors.put(repr(exc))
        finally:
            conn.close()
            finished.set()

    thread = threading.Thread(target=revoke, daemon=True)
    thread.start()
    try:
        pid = revoker_pid.get(timeout=5)
        observed = wait_for_blocker(dsn, pid, verifier_pid)
        verifier.commit()
        if not finished.wait(8):
            raise AssertionError("Revocation did not resume after verifier transaction committed")
        thread.join(timeout=1)
        if not errors.empty():
            raise AssertionError(errors.get())
        return {"test": "verifier lock winner completes before waiting revocation",
                "result": "PASS", "lock_wait": observed,
                "verified_status": initial_status, "revocation_committed_after_verifier": True}
    finally:
        if verifier.status != psycopg2.extensions.STATUS_READY:
            verifier.rollback()
        verifier.close()
        if thread.is_alive():
            thread.join(timeout=1)


def run_revocation_first_test(dsn: str, table: sql.Composed) -> dict:
    revoker = connect(dsn, "gate-a-revocation-winner")
    verifier_pid = queue.Queue()
    finished = threading.Event()
    outcome: queue.Queue = queue.Queue()
    with revoker.cursor() as cur:
        cur.execute(sql.SQL("UPDATE {} SET status = 'revoked' WHERE id = 1").format(table))
    revoker_pid = revoker.get_backend_pid()

    def verify():
        conn = connect(dsn, "gate-a-verifier-after-revocation")
        try:
            verifier_pid.put(conn.get_backend_pid())
            with conn.cursor() as cur:
                cur.execute(sql.SQL("SELECT status FROM {} WHERE id = 1 FOR SHARE").format(table))
                outcome.put(cur.fetchone()[0])
            conn.commit()
        except Exception as exc:
            conn.rollback()
            outcome.put(exc)
        finally:
            conn.close()
            finished.set()

    thread = threading.Thread(target=verify, daemon=True)
    thread.start()
    try:
        pid = verifier_pid.get(timeout=5)
        observed = wait_for_blocker(dsn, pid, revoker_pid)
        revoker.commit()
        if not finished.wait(8):
            raise AssertionError("Verifier did not resume after revocation committed")
        thread.join(timeout=1)
        result = outcome.get_nowait()
        if isinstance(result, Exception):
            raise result
        if result != "revoked":
            raise AssertionError(f"Verifier observed unexpected lifecycle state: {result!r}")
        return {"test": "revocation lock winner makes waiting verifier observe revoked",
                "result": "PASS", "lock_wait": observed, "observed_status": result}
    finally:
        if revoker.status != psycopg2.extensions.STATUS_READY:
            revoker.rollback()
        revoker.close()
        if thread.is_alive():
            thread.join(timeout=1)


def main() -> int:
    dsn = os.environ.get("GATE_A_DATABASE_URL")
    if not dsn:
        raise SystemExit("GATE_A_DATABASE_URL is required")
    require_disposable_loopback(dsn)
    admin = psycopg2.connect(dsn, connect_timeout=5, application_name="gate-a-fixture-setup")
    admin.autocommit = True
    schema_name = "gate_a_lock_" + uuid.uuid4().hex
    table = sql.SQL("{}.fixture_lock").format(sql.Identifier(schema_name))
    results = []
    try:
        with admin.cursor() as cur:
            cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema_name)))
            cur.execute(sql.SQL(
                "CREATE TABLE {} (id integer PRIMARY KEY, value integer NOT NULL, status text NOT NULL DEFAULT 'active')"
            ).format(table))
            cur.execute(sql.SQL("INSERT INTO {} (id, value) VALUES (1, 0)").format(table))
        results.append(run_blocking_share_test(dsn, table))
        results.append(run_key_share_compatibility_test(dsn, table))
        results.append(run_verifier_first_test(dsn, table))
        results.append(run_revocation_first_test(dsn, table))
        with admin.cursor() as cur:
            cur.execute("SHOW server_version_num")
            version = int(cur.fetchone()[0])
            if not 160000 <= version < 180000:
                raise AssertionError(f"Expected PostgreSQL 16 or 17, got server_version_num={version}")
        print(json.dumps({"schema": "snarg-pq.gate-a.lock-primitives.v1",
                          "server_version_num": version, "tests": results,
                          "gate_a_acceptance": False}, sort_keys=True))
        return 0
    finally:
        with admin.cursor() as cur:
            cur.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema_name)))
        admin.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(json.dumps({"status": "FAIL", "error": repr(exc),
                          "gate_a_acceptance": False}), file=sys.stderr)
        raise
