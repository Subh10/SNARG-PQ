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



def run_challenge_single_use_race(dsn: str, challenge: sql.Composed, binding: sql.Composed) -> dict:
    winner = connect(dsn, "gate-a-challenge-winner")
    with winner.cursor() as cur:
        cur.execute(sql.SQL("UPDATE {} SET consumed = TRUE WHERE challenge_id = 1 AND consumed = FALSE RETURNING challenge_id").format(challenge))
        if cur.fetchone() is None:
            raise AssertionError("Initial challenge consumption unexpectedly failed")
        cur.execute(sql.SQL("INSERT INTO {} (challenge_id, consumer) VALUES (1, 'winner')").format(binding))
    winner_pid = winner.get_backend_pid()
    waiter_pid = queue.Queue()
    outcome: queue.Queue = queue.Queue()
    finished = threading.Event()

    def consume():
        conn = connect(dsn, "gate-a-challenge-loser")
        try:
            waiter_pid.put(conn.get_backend_pid())
            with conn.cursor() as cur:
                cur.execute(sql.SQL("UPDATE {} SET consumed = TRUE WHERE challenge_id = 1 AND consumed = FALSE RETURNING challenge_id").format(challenge))
                won = cur.fetchone() is not None
                if won:
                    cur.execute(sql.SQL("INSERT INTO {} (challenge_id, consumer) VALUES (1, 'loser')").format(binding))
            conn.commit()
            outcome.put(won)
        except Exception as exc:
            conn.rollback()
            outcome.put(exc)
        finally:
            conn.close()
            finished.set()

    thread = threading.Thread(target=consume, daemon=True)
    thread.start()
    try:
        pid = waiter_pid.get(timeout=5)
        observed = wait_for_blocker(dsn, pid, winner_pid)
        winner.commit()
        if not finished.wait(8):
            raise AssertionError("Second challenge consumer did not resume after winner commit")
        thread.join(timeout=1)
        loser_won = outcome.get_nowait()
        if isinstance(loser_won, Exception):
            raise loser_won
        if loser_won:
            raise AssertionError("Both consumers committed the same challenge")
        check = connect(dsn, "gate-a-challenge-result-check")
        try:
            with check.cursor() as cur:
                cur.execute(sql.SQL("SELECT count(*) FROM {} WHERE challenge_id = 1").format(binding))
                binding_count = cur.fetchone()[0]
                cur.execute(sql.SQL("SELECT consumed FROM {} WHERE challenge_id = 1").format(challenge))
                consumed = cur.fetchone()[0]
            check.commit()
        finally:
            check.close()
        if binding_count != 1 or not consumed:
            raise AssertionError(f"Expected one committed binding and consumed challenge; got {binding_count=}, {consumed=}")
        return {"test": "concurrent challenge single-use: exactly one committed consumer",
                "result": "PASS", "lock_wait": observed, "committed_bindings": binding_count,
                "loser_consumed": loser_won}
    finally:
        if winner.status != psycopg2.extensions.STATUS_READY:
            winner.rollback()
        winner.close()
        if thread.is_alive():
            thread.join(timeout=1)


def run_challenge_winner_rollback(dsn: str, challenge: sql.Composed, binding: sql.Composed) -> dict:
    winner = connect(dsn, "gate-a-challenge-rollback-winner")
    with winner.cursor() as cur:
        cur.execute(sql.SQL("UPDATE {} SET consumed = TRUE WHERE challenge_id = 2 AND consumed = FALSE RETURNING challenge_id").format(challenge))
        if cur.fetchone() is None:
            raise AssertionError("Rollback scenario initial consumption unexpectedly failed")
        cur.execute(sql.SQL("INSERT INTO {} (challenge_id, consumer) VALUES (2, 'rollback-winner')").format(binding))
    winner_pid = winner.get_backend_pid()
    waiter_pid = queue.Queue()
    outcome: queue.Queue = queue.Queue()
    finished = threading.Event()

    def consume_after_rollback():
        conn = connect(dsn, "gate-a-challenge-after-rollback")
        try:
            waiter_pid.put(conn.get_backend_pid())
            with conn.cursor() as cur:
                cur.execute(sql.SQL("UPDATE {} SET consumed = TRUE WHERE challenge_id = 2 AND consumed = FALSE RETURNING challenge_id").format(challenge))
                won = cur.fetchone() is not None
                if won:
                    cur.execute(sql.SQL("INSERT INTO {} (challenge_id, consumer) VALUES (2, 'retry')").format(binding))
            conn.commit()
            outcome.put(won)
        except Exception as exc:
            conn.rollback()
            outcome.put(exc)
        finally:
            conn.close()
            finished.set()

    thread = threading.Thread(target=consume_after_rollback, daemon=True)
    thread.start()
    try:
        pid = waiter_pid.get(timeout=5)
        observed = wait_for_blocker(dsn, pid, winner_pid)
        winner.rollback()
        if not finished.wait(8):
            raise AssertionError("Retry consumer did not resume after winner rollback")
        thread.join(timeout=1)
        retry_won = outcome.get_nowait()
        if isinstance(retry_won, Exception):
            raise retry_won
        if not retry_won:
            raise AssertionError("Second consumer did not acquire challenge after first transaction rolled back")
        check = connect(dsn, "gate-a-challenge-rollback-result-check")
        try:
            with check.cursor() as cur:
                cur.execute(sql.SQL("SELECT count(*) FROM {} WHERE challenge_id = 2").format(binding))
                binding_count = cur.fetchone()[0]
                cur.execute(sql.SQL("SELECT consumed FROM {} WHERE challenge_id = 2").format(challenge))
                consumed = cur.fetchone()[0]
            check.commit()
        finally:
            check.close()
        if binding_count != 1 or not consumed:
            raise AssertionError(f"Expected only retry binding after rollback; got {binding_count=}, {consumed=}")
        return {"test": "challenge consumption and binding roll back atomically; waiter may consume",
                "result": "PASS", "lock_wait": observed, "committed_bindings": binding_count,
                "retry_won_after_rollback": retry_won}
    finally:
        if winner.status != psycopg2.extensions.STATUS_READY:
            winner.rollback()
        winner.close()
        if thread.is_alive():
            thread.join(timeout=1)


def assert_preparatory_identity_tables_isolated(conn, challenge: sql.Composed,
                                                 binding: sql.Composed,
                                                 authority: sql.Composed) -> None:
    """Fixture guard: identity tables have no triggers/FKs crossing into authority."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT to_regclass(%s)::oid, to_regclass(%s)::oid, to_regclass(%s)::oid",
            (challenge.as_string(conn), binding.as_string(conn), authority.as_string(conn)),
        )
        challenge_oid, binding_oid, authority_oid = cur.fetchone()
        if not all((challenge_oid, binding_oid, authority_oid)):
            raise AssertionError("Expected all isolated fixture tables to exist")
        cur.execute(
            """
            SELECT conname
              FROM pg_constraint
             WHERE contype = 'f'
               AND (
                   conrelid IN (%s, %s, %s)
                   OR confrelid IN (%s, %s, %s)
               )
            """,
            (challenge_oid, binding_oid, authority_oid,
             challenge_oid, binding_oid, authority_oid),
        )
        foreign_keys = [row[0] for row in cur.fetchall()]
        cur.execute(
            """
            SELECT tgname
              FROM pg_trigger
             WHERE NOT tgisinternal
               AND tgrelid IN (%s, %s)
            """,
            (challenge_oid, binding_oid),
        )
        triggers = [row[0] for row in cur.fetchall()]
        if foreign_keys or triggers:
            raise AssertionError(
                f"Preparatory identity fixture is not isolated: {foreign_keys=}, {triggers=}"
            )


def assert_no_authority_relation_lock(conn, authority: sql.Composed) -> None:
    with conn.cursor() as cur:
        cur.execute("SELECT to_regclass(%s)::oid", (authority.as_string(conn),))
        authority_oid = cur.fetchone()[0]
        cur.execute(
            "SELECT locktype, mode, granted FROM pg_locks "
            "WHERE pid = pg_backend_pid() AND relation = %s",
            (authority_oid,),
        )
        locks = cur.fetchall()
        if locks:
            raise AssertionError(f"Preparatory identity write acquired authority relation locks: {locks!r}")


def run_challenge_issuance_isolation(dsn: str, challenge: sql.Composed,
                                     binding: sql.Composed, authority: sql.Composed) -> dict:
    conn = connect(dsn, "gate-a-challenge-issuance-isolation")
    try:
        assert_preparatory_identity_tables_isolated(conn, challenge, binding, authority)
        with conn.cursor() as cur:
            cur.execute(sql.SQL(
                "INSERT INTO {} (challenge_id, consumed) VALUES (3, FALSE)"
            ).format(challenge))
        assert_no_authority_relation_lock(conn, authority)
        with conn.cursor() as cur:
            cur.execute(sql.SQL("SELECT value FROM {} WHERE id = 1").format(authority))
            authority_value = cur.fetchone()[0]
        if authority_value != 0:
            raise AssertionError("Challenge issuance changed canonical authority fixture state")
        conn.commit()
        return {
            "test": "Model A challenge issuance has no authority-side effects",
            "result": "PASS",
            "trigger_and_foreign_key_isolation": True,
            "authority_relation_locks": 0,
            "authority_fixture_unchanged": True,
        }
    finally:
        if conn.status != psycopg2.extensions.STATUS_READY:
            conn.rollback()
        conn.close()


def run_binding_creation_isolation(dsn: str, challenge: sql.Composed,
                                   binding: sql.Composed, authority: sql.Composed) -> dict:
    conn = connect(dsn, "gate-a-binding-creation-isolation")
    try:
        assert_preparatory_identity_tables_isolated(conn, challenge, binding, authority)
        with conn.cursor() as cur:
            cur.execute(sql.SQL(
                "UPDATE {} SET consumed = TRUE "
                "WHERE challenge_id = 3 AND consumed = FALSE RETURNING challenge_id"
            ).format(challenge))
            if cur.fetchone() is None:
                raise AssertionError("Binding fixture requires one successfully consumed challenge")
            cur.execute(sql.SQL(
                "INSERT INTO {} (challenge_id, consumer) VALUES (3, 'verified-binding')"
            ).format(binding))
        assert_no_authority_relation_lock(conn, authority)
        with conn.cursor() as cur:
            cur.execute(sql.SQL("SELECT value FROM {} WHERE id = 1").format(authority))
            authority_value = cur.fetchone()[0]
        if authority_value != 0:
            raise AssertionError("Verified-binding creation changed canonical authority fixture state")
        conn.commit()
        return {
            "test": "Model A verified-binding creation is isolated from authority",
            "result": "PASS",
            "trigger_and_foreign_key_isolation": True,
            "authority_relation_locks": 0,
            "authority_fixture_unchanged": True,
        }
    finally:
        if conn.status != psycopg2.extensions.STATUS_READY:
            conn.rollback()
        conn.close()



def run_preparatory_identity_rollback(dsn: str, challenge: sql.Composed,
                                      binding: sql.Composed, authority: sql.Composed) -> dict:
    """Prove preparatory identity writes roll back without authority effects."""
    issuance = connect(dsn, "gate-a-challenge-issuance-rollback")
    try:
        assert_preparatory_identity_tables_isolated(issuance, challenge, binding, authority)
        with issuance.cursor() as cur:
            cur.execute(sql.SQL(
                "INSERT INTO {} (challenge_id, consumed) VALUES (4, FALSE)"
            ).format(challenge))
        assert_no_authority_relation_lock(issuance, authority)
        issuance.rollback()
    finally:
        issuance.close()

    binding_tx = connect(dsn, "gate-a-binding-creation-rollback")
    try:
        assert_preparatory_identity_tables_isolated(binding_tx, challenge, binding, authority)
        with binding_tx.cursor() as cur:
            cur.execute(sql.SQL(
                "UPDATE {} SET consumed = TRUE WHERE challenge_id = 5 AND consumed = FALSE RETURNING challenge_id"
            ).format(challenge))
            if cur.fetchone() is None:
                raise AssertionError("Binding rollback fixture challenge was not available")
            cur.execute(sql.SQL(
                "INSERT INTO {} (challenge_id, consumer) VALUES (5, 'rollback-only-binding')"
            ).format(binding))
        assert_no_authority_relation_lock(binding_tx, authority)
        binding_tx.rollback()
    finally:
        binding_tx.close()

    check = connect(dsn, "gate-a-preparatory-rollback-result-check")
    try:
        with check.cursor() as cur:
            cur.execute(sql.SQL("SELECT count(*) FROM {} WHERE challenge_id = 4").format(challenge))
            issuance_rows = cur.fetchone()[0]
            cur.execute(sql.SQL("SELECT consumed FROM {} WHERE challenge_id = 5").format(challenge))
            challenge_consumed = cur.fetchone()[0]
            cur.execute(sql.SQL("SELECT count(*) FROM {} WHERE challenge_id = 5").format(binding))
            binding_rows = cur.fetchone()[0]
            cur.execute(sql.SQL("SELECT value FROM {} WHERE id = 1").format(authority))
            authority_value = cur.fetchone()[0]
        check.commit()
    finally:
        check.close()

    if issuance_rows != 0 or challenge_consumed or binding_rows != 0 or authority_value != 0:
        raise AssertionError(
            f"Preparatory rollback leaked state: {issuance_rows=}, {challenge_consumed=}, "
            f"{binding_rows=}, {authority_value=}"
        )
    return {
        "test": "challenge issuance and verified-binding creation roll back atomically",
        "result": "PASS",
        "issuance_rows_after_rollback": issuance_rows,
        "challenge_consumed_after_binding_rollback": challenge_consumed,
        "bindings_after_rollback": binding_rows,
        "authority_fixture_unchanged": True,
    }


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
        challenge = sql.SQL("{}.fixture_challenge").format(sql.Identifier(schema_name))
        binding = sql.SQL("{}.fixture_challenge_binding").format(sql.Identifier(schema_name))
        authority = sql.SQL("{}.fixture_authority").format(sql.Identifier(schema_name))
        with admin.cursor() as cur:
            cur.execute(sql.SQL("CREATE TABLE {} (challenge_id integer PRIMARY KEY, consumed boolean NOT NULL DEFAULT FALSE)").format(challenge))
            cur.execute(sql.SQL("CREATE TABLE {} (challenge_id integer NOT NULL, consumer text NOT NULL)").format(binding))
            cur.execute(sql.SQL("CREATE TABLE {} (id integer PRIMARY KEY, value integer NOT NULL)").format(authority))
            cur.execute(sql.SQL("INSERT INTO {} (challenge_id) VALUES (1), (2), (5)").format(challenge))
            cur.execute(sql.SQL("INSERT INTO {} (id, value) VALUES (1, 0)").format(authority))
        results.append(run_blocking_share_test(dsn, table))
        results.append(run_key_share_compatibility_test(dsn, table))
        results.append(run_verifier_first_test(dsn, table))
        results.append(run_revocation_first_test(dsn, table))
        results.append(run_challenge_single_use_race(dsn, challenge, binding))
        results.append(run_challenge_winner_rollback(dsn, challenge, binding))
        results.append(run_challenge_issuance_isolation(dsn, challenge, binding, authority))
        results.append(run_binding_creation_isolation(dsn, challenge, binding, authority))
        results.append(run_preparatory_identity_rollback(dsn, challenge, binding, authority))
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
