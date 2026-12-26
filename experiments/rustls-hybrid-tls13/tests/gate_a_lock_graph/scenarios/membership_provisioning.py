#!/usr/bin/env python3
"""Canonical-migration membership provisioning races (fixture only).

Runs after canonical_schema_contract.py against a disposable PG16/17 database.
This exercises the real membership partial unique index and epoch triggers,
but deliberately does not pretend that a production provisioning API exists.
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


def connect(dsn: str, name: str):
    conn = psycopg2.connect(dsn, connect_timeout=5, application_name=name)
    conn.autocommit = False
    with conn.cursor() as cur:
        cur.execute("SET lock_timeout = '8s'")
        cur.execute("SET statement_timeout = '15s'")
    return conn


def seed(admin, suffix: str) -> tuple[str, int, int]:
    tenant = f"fixture-membership-race-{suffix}"
    with admin.cursor() as cur:
        cur.execute(
            "INSERT INTO snarg_control.tenants(tenant_id, display_name, status) "
            "VALUES (%s, %s, 'active')",
            (tenant, tenant),
        )
        cur.execute(
            "INSERT INTO snarg_control.principals(issuer, subject, principal_type, status) "
            "VALUES (%s, %s, 'service', 'active') RETURNING principal_id",
            (f"https://fixture.invalid/{suffix}", f"principal-{suffix}"),
        )
        principal_id = cur.fetchone()[0]
        cur.execute(
            "SELECT authorization_epoch FROM snarg_control.tenant_authority_state "
            "WHERE tenant_id = %s", (tenant,)
        )
        epoch = cur.fetchone()[0]
    admin.commit()
    return tenant, principal_id, epoch


def lock_provisioning_graph(conn, tenant: str, principal_id: int) -> tuple[str, list[int]]:
    """Fixture protocol: principal -> tenant -> memberships -> tenant state."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT status FROM snarg_control.principals "
            "WHERE principal_id = %s FOR UPDATE", (principal_id,)
        )
        row = cur.fetchone()
        if row is None:
            raise AssertionError("fixture principal disappeared")
        principal_status = row[0]

        cur.execute(
            'SELECT tenant_id FROM snarg_control.tenants WHERE tenant_id = %s '
            'ORDER BY tenant_id COLLATE "C" FOR UPDATE', (tenant,)
        )
        locked_tenants = [r[0] for r in cur.fetchall()]
        if locked_tenants != [tenant]:
            raise AssertionError(f"tenant lock set mismatch: {locked_tenants!r}")

        cur.execute(
            "SELECT membership_id FROM snarg_control.memberships "
            "WHERE principal_id = %s ORDER BY membership_id FOR UPDATE",
            (principal_id,),
        )
        membership_ids = [r[0] for r in cur.fetchall()]

        cur.execute(
            'SELECT tenant_id FROM snarg_control.tenant_authority_state '
            'WHERE tenant_id = %s ORDER BY tenant_id COLLATE "C" FOR UPDATE',
            (tenant,),
        )
        if [r[0] for r in cur.fetchall()] != [tenant]:
            raise AssertionError("tenant authority-state row missing")
    return principal_status, membership_ids


def wait_for_blocker(dsn: str, waiter_pid: int, blocker_pid: int) -> dict:
    monitor = psycopg2.connect(
        dsn, connect_timeout=5, application_name="gate-a-membership-race-monitor"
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


def provision(conn, tenant: str, principal_id: int) -> dict:
    status, existing = lock_provisioning_graph(conn, tenant, principal_id)
    if status != "active":
        return {"outcome": "rejected_principal_not_active", "existing_memberships": existing}
    with conn.cursor() as cur:
        cur.execute(
            "SELECT membership_id, status FROM snarg_control.memberships "
            "WHERE tenant_id = %s AND principal_id = %s "
            "AND status IN ('active', 'suspended') ORDER BY membership_id",
            (tenant, principal_id),
        )
        live = cur.fetchall()
        if live:
            return {
                "outcome": "already_has_live_membership",
                "existing_memberships": [r[0] for r in live],
            }
        cur.execute(
            "INSERT INTO snarg_control.memberships(tenant_id, principal_id, status) "
            "VALUES (%s, %s, 'active') RETURNING membership_id",
            (tenant, principal_id),
        )
        membership_id = cur.fetchone()[0]
    return {"outcome": "created", "membership_id": membership_id}


def revoke(conn, tenant: str, principal_id: int) -> dict:
    status, membership_ids = lock_provisioning_graph(conn, tenant, principal_id)
    if status == "revoked":
        return {"outcome": "already_revoked", "membership_ids": membership_ids}
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE snarg_control.principals SET status = 'revoked' "
            "WHERE principal_id = %s", (principal_id,)
        )
    return {"outcome": "revoked", "membership_ids": membership_ids}


def read_final(admin, tenant: str, principal_id: int) -> dict:
    with admin.cursor() as cur:
        cur.execute(
            "SELECT status FROM snarg_control.principals WHERE principal_id = %s",
            (principal_id,),
        )
        principal_status = cur.fetchone()[0]
        cur.execute(
            "SELECT membership_id, status FROM snarg_control.memberships "
            "WHERE tenant_id = %s AND principal_id = %s ORDER BY membership_id",
            (tenant, principal_id),
        )
        memberships = [{"membership_id": r[0], "status": r[1]} for r in cur.fetchall()]
        cur.execute(
            "SELECT authorization_epoch FROM snarg_control.tenant_authority_state "
            "WHERE tenant_id = %s", (tenant,)
        )
        epoch = cur.fetchone()[0]
    admin.commit()
    return {
        "principal_status": principal_status,
        "memberships": memberships,
        "authorization_epoch": epoch,
    }


def run_order_race(dsn: str, admin, first: str, suffix: str) -> dict:
    tenant, principal_id, initial_epoch = seed(admin, suffix)
    holder = connect(dsn, f"gate-a-membership-{first}-holder")
    waiter_pid_q: queue.Queue[int] = queue.Queue()
    result_q: queue.Queue = queue.Queue()
    done = threading.Event()
    holder_pid = holder.get_backend_pid()

    if first == "provisioning":
        holder_result = provision(holder, tenant, principal_id)
        if holder_result["outcome"] != "created":
            raise AssertionError(f"provisioner did not win: {holder_result!r}")
    elif first == "revocation":
        holder_result = revoke(holder, tenant, principal_id)
        if holder_result["outcome"] != "revoked":
            raise AssertionError(f"revoker did not win: {holder_result!r}")
    else:
        raise ValueError(first)

    def waiter():
        conn = connect(dsn, f"gate-a-membership-{first}-waiter")
        try:
            waiter_pid_q.put(conn.get_backend_pid())
            if first == "provisioning":
                outcome = revoke(conn, tenant, principal_id)
            else:
                outcome = provision(conn, tenant, principal_id)
            conn.commit()
            result_q.put(outcome)
        except Exception as exc:
            conn.rollback()
            result_q.put(exc)
        finally:
            conn.close()
            done.set()

    thread = threading.Thread(target=waiter, daemon=True)
    thread.start()
    waiter_pid = waiter_pid_q.get(timeout=5)
    blocked = wait_for_blocker(dsn, waiter_pid, holder_pid)
    holder.commit()
    if not done.wait(12):
        raise AssertionError("waiting transaction did not finish after holder commit")
    thread.join(timeout=1)
    waiter_result = result_q.get_nowait()
    if isinstance(waiter_result, Exception):
        raise waiter_result

    final = read_final(admin, tenant, principal_id)
    if final["principal_status"] != "revoked":
        raise AssertionError(f"principal did not end revoked: {final!r}")
    if first == "provisioning":
        if len(final["memberships"]) != 1 or waiter_result["outcome"] != "revoked":
            raise AssertionError(f"provisioning-first outcome mismatch: {final!r}, {waiter_result!r}")
        expected_epoch = initial_epoch + 2
    else:
        if final["memberships"] or waiter_result["outcome"] != "rejected_principal_not_active":
            raise AssertionError(f"revocation-first outcome mismatch: {final!r}, {waiter_result!r}")
        # No membership exists in this schedule, so the canonical principal
        # trigger has no tenant row to fan out to; the epoch stays unchanged.
        expected_epoch = initial_epoch
    if final["authorization_epoch"] != expected_epoch:
        raise AssertionError(
            f"unexpected authorization epoch: {final['authorization_epoch']} != {expected_epoch}"
        )
    return {
        "winner": first,
        "holder_result": holder_result,
        "waiter_result": waiter_result,
        "blocked_wait": blocked,
        "final_state": final,
        "expected_authorization_epoch": expected_epoch,
        "both_transactions_used_separate_backends": holder_pid != waiter_pid,
        "fixture_only": True,
        "production_api_tested": False,
        "gate_a_acceptance": False,
    }


def run_two_provisioners(dsn: str, admin, suffix: str) -> dict:
    tenant, principal_id, initial_epoch = seed(admin, suffix)
    first = connect(dsn, "gate-a-membership-provisioner-one")
    waiter_pid_q: queue.Queue[int] = queue.Queue()
    result_q: queue.Queue = queue.Queue()
    done = threading.Event()
    first_pid = first.get_backend_pid()
    first_result = provision(first, tenant, principal_id)
    if first_result["outcome"] != "created":
        raise AssertionError(f"first provisioner failed to create: {first_result!r}")

    def second_provisioner():
        conn = connect(dsn, "gate-a-membership-provisioner-two")
        try:
            waiter_pid_q.put(conn.get_backend_pid())
            result = provision(conn, tenant, principal_id)
            conn.commit()
            result_q.put(result)
        except Exception as exc:
            conn.rollback()
            result_q.put(exc)
        finally:
            conn.close()
            done.set()

    thread = threading.Thread(target=second_provisioner, daemon=True)
    thread.start()
    second_pid = waiter_pid_q.get(timeout=5)
    blocked = wait_for_blocker(dsn, second_pid, first_pid)
    first.commit()
    if not done.wait(12):
        raise AssertionError("second provisioner did not finish after first commit")
    thread.join(timeout=1)
    second_result = result_q.get_nowait()
    if isinstance(second_result, Exception):
        raise second_result

    final = read_final(admin, tenant, principal_id)
    live = [m for m in final["memberships"] if m["status"] in ("active", "suspended")]
    if len(live) != 1 or second_result["outcome"] != "already_has_live_membership":
        raise AssertionError(f"two-provisioner serialization failed: {final!r}, {second_result!r}")
    if final["authorization_epoch"] != initial_epoch + 1:
        raise AssertionError("duplicate provisioning unexpectedly changed the epoch")
    return {
        "winner": "first_provisioner",
        "first_result": first_result,
        "second_result": second_result,
        "blocked_wait": blocked,
        "final_state": final,
        "one_live_membership_episode": True,
        "partial_unique_index_present": True,
        "fixture_only": True,
        "production_api_tested": False,
        "gate_a_acceptance": False,
    }



def seed_multi_tenant(admin, suffix: str) -> tuple[str, int, list[str], dict[str, int]]:
    """Create two existing tenant memberships plus a third provisioning target."""
    tenant_ids = [
        f"fixture-membership-multi-{suffix}-a",
        f"fixture-membership-multi-{suffix}-b",
        f"fixture-membership-multi-{suffix}-c",
    ]
    target = tenant_ids[2]
    with admin.cursor() as cur:
        for tenant in tenant_ids:
            cur.execute(
                "INSERT INTO snarg_control.tenants(tenant_id, display_name, status) "
                "VALUES (%s, %s, 'active')",
                (tenant, tenant),
            )
        cur.execute(
            "INSERT INTO snarg_control.principals(issuer, subject, principal_type, status) "
            "VALUES (%s, %s, 'service', 'active') RETURNING principal_id",
            (f"https://fixture.invalid/multi/{suffix}", f"principal-multi-{suffix}"),
        )
        principal_id = cur.fetchone()[0]
        for tenant in tenant_ids[:2]:
            cur.execute(
                "INSERT INTO snarg_control.memberships(tenant_id, principal_id, status) "
                "VALUES (%s, %s, 'active')",
                (tenant, principal_id),
            )
        cur.execute(
            "SELECT tenant_id, authorization_epoch FROM snarg_control.tenant_authority_state "
            "WHERE tenant_id = ANY(%s) ORDER BY tenant_id COLLATE \"C\"",
            (tenant_ids,),
        )
        epochs = dict(cur.fetchall())
    admin.commit()
    return target, principal_id, tenant_ids, epochs


def lock_multi_tenant_graph(conn, target: str, principal_id: int) -> tuple[str, list[str], list[int]]:
    """Lock principal, all affected tenants, memberships, then all affected states."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT status FROM snarg_control.principals "
            "WHERE principal_id = %s FOR UPDATE",
            (principal_id,),
        )
        row = cur.fetchone()
        if row is None:
            raise AssertionError("multi-tenant fixture principal disappeared")
        status = row[0]

        cur.execute(
            "SELECT tenant_id, membership_id FROM snarg_control.memberships "
            "WHERE principal_id = %s ORDER BY tenant_id COLLATE \"C\", membership_id",
            (principal_id,),
        )
        memberships = cur.fetchall()
        tenant_ids = sorted({row[0] for row in memberships} | {target})

        cur.execute(
            'SELECT tenant_id FROM snarg_control.tenants '
            'WHERE tenant_id = ANY(%s) ORDER BY tenant_id COLLATE "C" FOR UPDATE',
            (tenant_ids,),
        )
        locked_tenants = [row[0] for row in cur.fetchall()]
        if locked_tenants != tenant_ids:
            raise AssertionError(f"multi-tenant tenant lock mismatch: {locked_tenants!r}")

        cur.execute(
            "SELECT membership_id FROM snarg_control.memberships "
            "WHERE principal_id = %s ORDER BY membership_id FOR UPDATE",
            (principal_id,),
        )
        locked_memberships = [row[0] for row in cur.fetchall()]
        expected_memberships = sorted(row[1] for row in memberships)
        if locked_memberships != expected_memberships:
            raise AssertionError("multi-tenant membership lock set changed")

        cur.execute(
            'SELECT tenant_id FROM snarg_control.tenant_authority_state '
            'WHERE tenant_id = ANY(%s) ORDER BY tenant_id COLLATE "C" FOR UPDATE',
            (tenant_ids,),
        )
        locked_states = [row[0] for row in cur.fetchall()]
        if locked_states != tenant_ids:
            raise AssertionError(f"multi-tenant state lock mismatch: {locked_states!r}")
    return status, tenant_ids, locked_memberships


def multi_tenant_provision(conn, target: str, principal_id: int) -> dict:
    status, tenant_ids, existing = lock_multi_tenant_graph(conn, target, principal_id)
    if status != "active":
        return {"outcome": "rejected_principal_not_active", "tenant_ids": tenant_ids}
    with conn.cursor() as cur:
        cur.execute(
            "SELECT membership_id FROM snarg_control.memberships "
            "WHERE tenant_id = %s AND principal_id = %s "
            "AND status IN ('active', 'suspended') ORDER BY membership_id",
            (target, principal_id),
        )
        if cur.fetchall():
            return {"outcome": "already_has_live_membership", "tenant_ids": tenant_ids}
        cur.execute(
            "INSERT INTO snarg_control.memberships(tenant_id, principal_id, status) "
            "VALUES (%s, %s, 'active') RETURNING membership_id",
            (target, principal_id),
        )
        membership_id = cur.fetchone()[0]
    return {"outcome": "created", "membership_id": membership_id, "tenant_ids": tenant_ids}


def multi_tenant_revoke(conn, target: str, principal_id: int) -> dict:
    status, tenant_ids, membership_ids = lock_multi_tenant_graph(conn, target, principal_id)
    if status == "revoked":
        return {"outcome": "already_revoked", "tenant_ids": tenant_ids}
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE snarg_control.principals SET status = 'revoked' "
            "WHERE principal_id = %s",
            (principal_id,),
        )
    return {"outcome": "revoked", "tenant_ids": tenant_ids, "membership_ids": membership_ids}


def run_multi_tenant_race(dsn: str, admin, first: str, suffix: str) -> dict:
    target, principal_id, tenant_ids, before_epochs = seed_multi_tenant(admin, suffix)
    holder = connect(dsn, f"gate-a-multi-tenant-{first}-holder")
    waiter_pid_q: queue.Queue[int] = queue.Queue()
    result_q: queue.Queue = queue.Queue()
    done = threading.Event()
    holder_pid = holder.get_backend_pid()

    if first == "provisioning":
        holder_result = multi_tenant_provision(holder, target, principal_id)
        if holder_result["outcome"] != "created":
            raise AssertionError(f"multi-tenant provisioner did not win: {holder_result!r}")
    elif first == "revocation":
        holder_result = multi_tenant_revoke(holder, target, principal_id)
        if holder_result["outcome"] != "revoked":
            raise AssertionError(f"multi-tenant revoker did not win: {holder_result!r}")
    else:
        raise ValueError(first)

    def waiter():
        conn = connect(dsn, f"gate-a-multi-tenant-{first}-waiter")
        try:
            waiter_pid_q.put(conn.get_backend_pid())
            outcome = (
                multi_tenant_revoke(conn, target, principal_id)
                if first == "provisioning"
                else multi_tenant_provision(conn, target, principal_id)
            )
            conn.commit()
            result_q.put(outcome)
        except Exception as exc:
            conn.rollback()
            result_q.put(exc)
        finally:
            conn.close()
            done.set()

    thread = threading.Thread(target=waiter, daemon=True)
    thread.start()
    waiter_pid = waiter_pid_q.get(timeout=5)
    blocked = wait_for_blocker(dsn, waiter_pid, holder_pid)
    holder.commit()
    if not done.wait(12):
        raise AssertionError("multi-tenant waiter did not finish after holder commit")
    thread.join(timeout=1)
    waiter_result = result_q.get_nowait()
    if isinstance(waiter_result, Exception):
        raise waiter_result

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
        cur.execute(
            "SELECT membership_id, status FROM snarg_control.memberships "
            "WHERE tenant_id = %s AND principal_id = %s ORDER BY membership_id",
            (target, principal_id),
        )
        target_memberships = cur.fetchall()
    admin.commit()

    expected_epochs = dict(before_epochs)
    if first == "provisioning":
        for tenant in tenant_ids[:2]:
            expected_epochs[tenant] += 1  # principal revocation fans out to existing memberships
        expected_epochs[target] += 2  # membership INSERT, then principal revocation fan-out
        if len(target_memberships) != 1 or waiter_result["outcome"] != "revoked":
            raise AssertionError("multi-tenant provisioning-first schedule mismatch")
    else:
        for tenant in tenant_ids[:2]:
            expected_epochs[tenant] += 1  # revocation fans out to the two existing memberships
        if target_memberships or waiter_result["outcome"] != "rejected_principal_not_active":
            raise AssertionError("multi-tenant revocation-first schedule mismatch")

    if final_status != "revoked" or after_epochs != expected_epochs:
        raise AssertionError(
            f"multi-tenant final state mismatch: status={final_status!r}, "
            f"epochs={after_epochs!r}, expected={expected_epochs!r}"
        )
    return {
        "winner": first,
        "tenant_ids_locked_in_C_order": tenant_ids,
        "lock_order": ["principal", "all affected tenants(C)", "all memberships(id)", "all affected tenant authority states(C)"],
        "holder_result": holder_result,
        "waiter_result": waiter_result,
        "blocked_wait": blocked,
        "before_epochs": before_epochs,
        "after_epochs": after_epochs,
        "target_memberships": target_memberships,
        "multi_tenant_lock_set_verified": True,
        "fixture_only": True,
        "production_api_tested": False,
        "gate_a_acceptance": False,
    }

def main() -> int:
    dsn = os.environ.get("GATE_A_DATABASE_URL")
    if not dsn:
        raise SystemExit("GATE_A_DATABASE_URL is required")
    admin = psycopg2.connect(
        dsn, connect_timeout=5, application_name="gate-a-membership-fixture-admin"
    )
    admin.autocommit = False
    try:
        with admin.cursor() as cur:
            cur.execute("SHOW server_version_num")
            version = int(cur.fetchone()[0])
            if not 160000 <= version < 180000:
                raise AssertionError(f"expected PostgreSQL 16 or 17, got {version}")
            cur.execute(
                "SELECT to_regclass('snarg_control.memberships'), "
                "to_regclass('snarg_control.memberships_one_live_episode_uq'), "
                "to_regclass('snarg_control.tenant_authority_state')"
            )
            expected = (
                "snarg_control.memberships",
                "snarg_control.memberships_one_live_episode_uq",
                "snarg_control.tenant_authority_state",
            )
            if cur.fetchone() != expected:
                raise AssertionError("canonical membership schema/index must be applied first")
        admin.commit()
        results = [
            run_order_race(dsn, admin, "provisioning", uuid.uuid4().hex),
            run_order_race(dsn, admin, "revocation", uuid.uuid4().hex),
            run_two_provisioners(dsn, admin, uuid.uuid4().hex),
            run_multi_tenant_race(dsn, admin, "provisioning", uuid.uuid4().hex),
            run_multi_tenant_race(dsn, admin, "revocation", uuid.uuid4().hex),
        ]
        print(json.dumps({
            "schema": "snarg-pq.gate-a.membership-provisioning-fixture.v1",
            "server_version_num": version,
            "scenarios": results,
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
        print(json.dumps({
            "status": "FAIL",
            "error": repr(exc),
            "fixture_only": True,
            "gate_a_acceptance": False,
        }), file=sys.stderr)
        raise
