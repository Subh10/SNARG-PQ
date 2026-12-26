#!/usr/bin/env python3
"""Canonical-migration principal-revocation lock schedule (fixture only).

This test seeds uniquely named rows in the canonical authority schema after
canonical_schema_contract.py has applied the migration. It exercises the
migration's real principal_epoch_update trigger and the proposed pre-lock
sequence, but does NOT call a production authorization API or establish Gate A.
"""
from __future__ import annotations

import json
import os
import queue
import sys
import threading
import time
import uuid

import psycopg2


def connect(dsn: str, application_name: str):
    conn = psycopg2.connect(
        dsn, connect_timeout=5, application_name=application_name
    )
    conn.autocommit = False
    with conn.cursor() as cur:
        cur.execute("SET lock_timeout = '8s'")
        cur.execute("SET statement_timeout = '15s'")
    return conn


def acquire_principal_graph(conn, principal_id: int) -> tuple[str, list[str]]:
    """Acquire the proposed canonical row set in principal/tenant/membership/state order."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT status FROM snarg_control.principals "
            "WHERE principal_id = %s FOR UPDATE",
            (principal_id,),
        )
        row = cur.fetchone()
        if row is None:
            raise AssertionError(f"missing fixture principal {principal_id}")
        status = row[0]

        # Enumeration is safe for this isolated fixture: the principal row is
        # already locked, and no provisioning API is running in this test.
        cur.execute(
            "SELECT tenant_id, membership_id "
            "FROM snarg_control.memberships WHERE principal_id = %s "
            'ORDER BY tenant_id COLLATE "C", membership_id',
            (principal_id,),
        )
        memberships = cur.fetchall()
        tenant_ids = sorted({row[0] for row in memberships})

        if tenant_ids:
            cur.execute(
                'SELECT tenant_id FROM snarg_control.tenants '
                'WHERE tenant_id = ANY(%s) ORDER BY tenant_id COLLATE "C" FOR UPDATE',
                (tenant_ids,),
            )
            locked_tenants = [row[0] for row in cur.fetchall()]
            if locked_tenants != tenant_ids:
                raise AssertionError(
                    f"tenant lock set mismatch: {locked_tenants!r} != {tenant_ids!r}"
                )

            cur.execute(
                "SELECT membership_id FROM snarg_control.memberships "
                "WHERE principal_id = %s ORDER BY membership_id FOR UPDATE",
                (principal_id,),
            )
            locked_memberships = [row[0] for row in cur.fetchall()]
            expected_memberships = sorted(row[1] for row in memberships)
            if locked_memberships != expected_memberships:
                raise AssertionError("membership lock set changed during fixture schedule")

            cur.execute(
                'SELECT tenant_id FROM snarg_control.tenant_authority_state '
                'WHERE tenant_id = ANY(%s) ORDER BY tenant_id COLLATE "C" FOR UPDATE',
                (tenant_ids,),
            )
            locked_states = [row[0] for row in cur.fetchall()]
            if locked_states != tenant_ids:
                raise AssertionError(
                    f"tenant authority-state lock set mismatch: {locked_states!r}"
                )
        return status, tenant_ids


def wait_for_blocker(dsn: str, waiter_pid: int, blocker_pid: int) -> dict:
    monitor = psycopg2.connect(
        dsn, connect_timeout=5, application_name="gate-a-principal-revocation-monitor"
    )
    monitor.autocommit = True
    deadline = time.monotonic() + 8.0
    last = None
    try:
        while time.monotonic() < deadline:
            with monitor.cursor() as cur:
                cur.execute(
                    "SELECT pg_blocking_pids(pid), wait_event_type, wait_event, "
                    "backend_xid::text, query FROM pg_stat_activity WHERE pid = %s",
                    (waiter_pid,),
                )
                last = cur.fetchone()
            if last and blocker_pid in (last[0] or []) and last[1] == "Lock":
                return {
                    "waiter_pid": waiter_pid,
                    "blocker_pid": blocker_pid,
                    "blocking_pids": last[0],
                    "wait_event_type": last[1],
                    "wait_event": last[2],
                    "waiter_xid": last[3],
                    "blocked_query": last[4],
                    "observed": True,
                }
            time.sleep(0.05)
    finally:
        monitor.close()
    raise AssertionError(f"expected principal-row blocker not observed: {last!r}")


def seed_fixture(admin, suffix: str) -> tuple[int, list[str], dict[str, int]]:
    tenant_ids = [f"fixture-principal-revocation-{suffix}-a",
                  f"fixture-principal-revocation-{suffix}-b"]
    with admin.cursor() as cur:
        for tenant_id in tenant_ids:
            cur.execute(
                "INSERT INTO snarg_control.tenants(tenant_id, display_name, status) "
                "VALUES (%s, %s, 'active')",
                (tenant_id, tenant_id),
            )
        cur.execute(
            "INSERT INTO snarg_control.principals(issuer, subject, principal_type, status) "
            "VALUES (%s, %s, 'service', 'active') RETURNING principal_id",
            (f"https://fixture.invalid/{suffix}", f"principal-{suffix}"),
        )
        principal_id = cur.fetchone()[0]
        for tenant_id in tenant_ids:
            cur.execute(
                "INSERT INTO snarg_control.memberships(tenant_id, principal_id, status) "
                "VALUES (%s, %s, 'active')",
                (tenant_id, principal_id),
            )
        cur.execute(
            "SELECT tenant_id, authorization_epoch FROM snarg_control.tenant_authority_state "
            "WHERE tenant_id = ANY(%s) ORDER BY tenant_id COLLATE \"C\"",
            (tenant_ids,),
        )
        epochs = dict(cur.fetchall())
    admin.commit()
    return principal_id, tenant_ids, epochs


def run_schedule(dsn: str, admin, holder_role: str, suffix: str) -> dict:
    principal_id, tenant_ids, before_epochs = seed_fixture(admin, suffix)
    holder = connect(dsn, f"gate-a-principal-holder-{holder_role}")
    waiter_pid_queue: queue.Queue[int] = queue.Queue()
    waiter_result: queue.Queue = queue.Queue()
    waiter_done = threading.Event()
    holder_pid = holder.get_backend_pid()

    initial_status, held_tenants = acquire_principal_graph(holder, principal_id)
    if held_tenants != tenant_ids or initial_status != "active":
        raise AssertionError("fixture did not begin with an active principal and two memberships")

    if holder_role == "revocation":
        with holder.cursor() as cur:
            cur.execute(
                "UPDATE snarg_control.principals SET status = 'revoked' "
                "WHERE principal_id = %s",
                (principal_id,),
            )
    elif holder_role != "authorization_fixture":
        raise ValueError(f"unknown holder role {holder_role}")

    def waiter():
        conn = connect(dsn, f"gate-a-principal-waiter-{holder_role}")
        try:
            waiter_pid_queue.put(conn.get_backend_pid())
            status, locked_tenants = acquire_principal_graph(conn, principal_id)
            if locked_tenants != tenant_ids:
                raise AssertionError("waiter did not lock every tenant membership")
            if holder_role == "authorization_fixture":
                if status != "active":
                    raise AssertionError(f"expected active principal, got {status!r}")
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE snarg_control.principals SET status = 'revoked' "
                        "WHERE principal_id = %s",
                        (principal_id,),
                    )
                waiter_result.put({"observed_status": status, "action": "revoked"})
            else:
                waiter_result.put({"observed_status": status, "action": "rejected_revoked"})
            conn.commit()
        except Exception as exc:
            conn.rollback()
            waiter_result.put(exc)
        finally:
            conn.close()
            waiter_done.set()

    thread = threading.Thread(target=waiter, daemon=True)
    thread.start()
    waiter_pid = waiter_pid_queue.get(timeout=5)
    blocked = wait_for_blocker(dsn, waiter_pid, holder_pid)
    holder.commit()
    if not waiter_done.wait(12):
        raise AssertionError("waiter did not finish after holder committed")
    thread.join(timeout=1)
    result = waiter_result.get_nowait()
    if isinstance(result, Exception):
        raise result

    with admin.cursor() as cur:
        cur.execute(
            "SELECT status FROM snarg_control.principals WHERE principal_id = %s",
            (principal_id,),
        )
        final_status = cur.fetchone()[0]
        cur.execute(
            "SELECT tenant_id, authorization_epoch FROM snarg_control.tenant_authority_state "
            "WHERE tenant_id = ANY(%s) ORDER BY tenant_id COLLATE \"C\"",
            (tenant_ids,),
        )
        after_epochs = dict(cur.fetchall())
    admin.commit()

    expected_epochs = {tenant: before_epochs[tenant] + 1 for tenant in tenant_ids}
    if final_status != "revoked" or after_epochs != expected_epochs:
        raise AssertionError(
            f"unexpected final state: status={final_status!r}, "
            f"epochs={after_epochs!r}, expected={expected_epochs!r}"
        )
    return {
        "schedule": f"{holder_role}_wins_then_waiter",
        "result": "PASS",
        "principal_id": principal_id,
        "tenant_ids": tenant_ids,
        "lock_order": ["principal", "tenants(C)", "memberships(id)", "tenant_authority_state(C)"],
        "blocked_wait": blocked,
        "waiter_result": result,
        "final_principal_status": final_status,
        "before_epochs": before_epochs,
        "after_epochs": after_epochs,
        "multi_tenant_trigger_fanout_verified": True,
        "fixture_only": True,
        "production_api_tested": False,
        "gate_a_acceptance": False,
    }


def main() -> int:
    dsn = os.environ.get("GATE_A_DATABASE_URL")
    if not dsn:
        raise SystemExit("GATE_A_DATABASE_URL is required")
    admin = psycopg2.connect(dsn, connect_timeout=5, application_name="gate-a-principal-fixture-admin")
    admin.autocommit = False
    try:
        with admin.cursor() as cur:
            cur.execute("SHOW server_version_num")
            version = int(cur.fetchone()[0])
            if not 160000 <= version < 180000:
                raise AssertionError(f"expected PostgreSQL 16 or 17, got {version}")
            cur.execute("SELECT to_regclass('snarg_control.principals'), "
                        "to_regclass('snarg_control.tenant_authority_state')")
            if cur.fetchone() != ("snarg_control.principals", "snarg_control.tenant_authority_state"):
                raise AssertionError("canonical authority migration must be applied before this scenario")
        admin.commit()
        results = [
            run_schedule(dsn, admin, "authorization_fixture", uuid.uuid4().hex),
            run_schedule(dsn, admin, "revocation", uuid.uuid4().hex),
        ]
        print(json.dumps({
            "schema": "snarg-pq.gate-a.principal-revocation-fixture.v1",
            "server_version_num": version,
            "schedules": results,
            "canonical_migration_applied": True,
            "fixture_only": True,
            "production_api_tested": False,
            "gate_a_acceptance": False,
        }, sort_keys=True))
        return 0
    finally:
        admin.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(json.dumps({"status": "FAIL", "error": repr(exc),
                          "fixture_only": True, "gate_a_acceptance": False}), file=sys.stderr)
        raise
