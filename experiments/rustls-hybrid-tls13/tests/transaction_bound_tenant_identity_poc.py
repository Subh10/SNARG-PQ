#!/usr/bin/env python3
"""Disposable PostgreSQL 16 end-to-end smoke for transaction-bound tenant identity."""
import os
import struct
import time
import uuid

import psycopg2
from nacl.signing import SigningKey
from psycopg2 import Binary

DB = "snarg_pgsodium_smoke"
ADMIN = dict(dbname=DB, user="postgres")
PASSWORD = "snarg-poc-only"


def connect(role, port=5432):
    return psycopg2.connect(
        dbname=DB, user=role, password=PASSWORD,
        host="127.0.0.1", port=port,
    )


def provision(signing_key):
    with psycopg2.connect(**ADMIN) as conn:
        with conn.cursor() as cur:
            cur.execute("ALTER ROLE snarg_runtime_a PASSWORD %s", (PASSWORD,))
            cur.execute("ALTER ROLE snarg_runtime_b PASSWORD %s", (PASSWORD,))
            cur.execute("GRANT snarg_provisioning_runtime TO snarg_runtime_a")
            cur.execute("GRANT snarg_broker_runtime TO snarg_runtime_a")
            cur.execute(
                """INSERT INTO snarg_identity.trusted_keys(key_id, issuer, public_key)
                   VALUES ('ci-key', 'ci-broker', %s)""",
                (Binary(bytes(signing_key.verify_key)),),
            )
            cur.execute(
                """INSERT INTO snarg_identity.tenant_records(tenant_id, record_id, payload)
                   VALUES ('tenant-a','a-1','A secret'), ('tenant-b','b-1','B secret')"""
            )
            # Seed the independent authority prototype for the end-to-end
            # verifier -> transaction binding -> membership provisioner path.
            cur.execute(
                """INSERT INTO snarg_control.tenants(tenant_id,display_name,status)
                   VALUES ('tenant-a','Tenant A','active'), ('tenant-b','Tenant B','active')"""
            )
            cur.execute(
                """INSERT INTO snarg_control.principals(issuer,subject,principal_type,status)
                   VALUES ('ci-broker','ci-user-tenant-a','human','active'),
                          ('ci-broker','ci-target-tenant-a','human','active'),
                          ('ci-broker','ci-unprivileged-tenant-a','human','active'),
                          ('ci-broker','ci-denied-target-tenant-a','human','active'),
                          ('ci-broker','ci-race-target-tenant-a','human','active'),
                          ('ci-broker','ci-pool-target-tenant-a','human','active'),
                          ('ci-broker','ci-concurrent-target-tenant-a','human','active'),
                          ('ci-broker','ci-revocation-target-tenant-a','human','active'),
                          ('ci-broker','ci-principal-revocation-target-tenant-a','human','active')"""
            )
            cur.execute(
                """INSERT INTO snarg_control.memberships(tenant_id,principal_id,status)
                   SELECT 'tenant-a',principal_id,'active'
                     FROM snarg_control.principals
                    WHERE issuer='ci-broker' AND subject='ci-user-tenant-a'"""
            )
            # The race-test target already belongs to tenant-b. Provisioning
            # under a tenant-a identity must add only a tenant-a episode and
            # must not rewrite or replace the independent tenant-b membership.
            cur.execute(
                """INSERT INTO snarg_control.memberships(tenant_id,principal_id,status)
                   SELECT 'tenant-b',principal_id,'active'
                     FROM snarg_control.principals
                    WHERE issuer='ci-broker' AND subject='ci-race-target-tenant-a'"""
            )
            cur.execute(
                """INSERT INTO snarg_control.memberships(tenant_id,principal_id,status)
                   SELECT 'tenant-b',principal_id,'active'
                     FROM snarg_control.principals
                    WHERE issuer='ci-broker' AND subject='ci-pool-target-tenant-a'"""
            )
            cur.execute(
                """INSERT INTO snarg_control.memberships(tenant_id,principal_id,status)
                   SELECT 'tenant-a',principal_id,'active'
                     FROM snarg_control.principals
                    WHERE issuer='ci-broker' AND subject='ci-revocation-target-tenant-a'"""
            )
            cur.execute(
                """INSERT INTO snarg_control.memberships(tenant_id,principal_id,status)
                   SELECT 'tenant-a',principal_id,'active'
                     FROM snarg_control.principals
                    WHERE issuer='ci-broker' AND subject='ci-principal-revocation-target-tenant-a'"""
            )
            cur.execute(
                """INSERT INTO snarg_control.roles(role_key,status,catalog_version)
                   VALUES ('ci.membership.admin','active',1),
                          ('ci.revocation.probe','active',1)"""
            )
            cur.execute(
                """INSERT INTO snarg_control.role_permissions(role_id,permission_id)
                   SELECT r.role_id,p.permission_id
                     FROM snarg_control.roles r
                     CROSS JOIN snarg_control.permissions p
                    WHERE r.role_key='ci.revocation.probe'
                      AND p.resource_key='tenant.memberships'
                      AND p.action_key='provision'"""
            )
            cur.execute(
                """INSERT INTO snarg_control.membership_roles(tenant_id,membership_id,role_id,granted_by)
                   SELECT m.tenant_id,m.membership_id,r.role_id,'ci-fixture'
                     FROM snarg_control.memberships m
                     JOIN snarg_control.principals p ON p.principal_id=m.principal_id
                     CROSS JOIN snarg_control.roles r
                    WHERE m.tenant_id='tenant-a'
                      AND p.issuer='ci-broker' AND p.subject='ci-revocation-target-tenant-a'
                      AND r.role_key='ci.revocation.probe'"""
            )
            cur.execute(
                """INSERT INTO snarg_control.membership_roles(tenant_id,membership_id,role_id,granted_by)
                   SELECT m.tenant_id,m.membership_id,r.role_id,'ci-fixture'
                     FROM snarg_control.memberships m
                     JOIN snarg_control.principals p ON p.principal_id=m.principal_id
                     CROSS JOIN snarg_control.roles r
                    WHERE m.tenant_id='tenant-a'
                      AND p.issuer='ci-broker' AND p.subject='ci-principal-revocation-target-tenant-a'
                      AND r.role_key='ci.revocation.probe'"""
            )
            cur.execute(
                """INSERT INTO snarg_control.role_permissions(role_id,permission_id)
                   SELECT r.role_id,p.permission_id
                     FROM snarg_control.roles r
                     CROSS JOIN snarg_control.permissions p
                    WHERE r.role_key='ci.membership.admin'
                      AND p.resource_key='tenant.memberships'
                      AND p.action_key='provision'"""
            )
            cur.execute(
                """INSERT INTO snarg_control.membership_roles(tenant_id,membership_id,role_id,granted_by)
                   SELECT m.tenant_id,m.membership_id,r.role_id,'ci-fixture'
                     FROM snarg_control.memberships m
                     JOIN snarg_control.principals p ON p.principal_id=m.principal_id
                     CROSS JOIN snarg_control.roles r
                    WHERE m.tenant_id='tenant-a'
                      AND p.issuer='ci-broker' AND p.subject='ci-user-tenant-a'
                      AND r.role_key='ci.membership.admin'"""
            )
            # The lifecycle authorization predicate intentionally ignores
            # legacy membership_roles. Seed the end-to-end actor permissions
            # as immutable, two-approved grant episodes instead.
            cur.execute(
                """INSERT INTO snarg_control.principals(issuer,subject,principal_type,status)
                   VALUES ('ci-broker','ci-approver-one','human','active'),
                          ('ci-broker','ci-approver-two','human','active')"""
            )
            cur.execute(
                """INSERT INTO snarg_control.memberships(tenant_id,principal_id,status)
                   SELECT 'tenant-a',principal_id,'active'
                     FROM snarg_control.principals
                    WHERE issuer='ci-broker'
                      AND subject IN ('ci-approver-one','ci-approver-two')"""
            )
            cur.execute(
                """INSERT INTO snarg_control.role_grant_requests
                       (tenant_id,membership_id,role_id,requester_principal_id,
                        request_digest,not_before,expires_at,reason_code)
                   SELECT m.tenant_id,m.membership_id,r.role_id,requester.principal_id,
                          decode(repeat('ab',32),'hex'),clock_timestamp(),NULL,
                          'ci_bootstrap'
                     FROM snarg_control.memberships m
                     JOIN snarg_control.principals target
                       ON target.principal_id=m.principal_id
                     JOIN snarg_control.principals requester
                       ON requester.issuer='ci-broker'
                      AND requester.subject='ci-user-tenant-a'
                     JOIN snarg_control.roles r
                       ON (target.subject='ci-user-tenant-a'
                           AND r.role_key='ci.membership.admin')
                       OR (target.subject IN (
                               'ci-revocation-target-tenant-a',
                               'ci-principal-revocation-target-tenant-a')
                           AND r.role_key='ci.revocation.probe')
                    WHERE m.tenant_id='tenant-a'
                      AND target.issuer='ci-broker'"""
            )
            cur.execute(
                """INSERT INTO snarg_control.role_grant_approvals
                       (request_id,request_digest,approver_principal_id,approval_expires_at)
                   SELECT q.request_id,q.request_digest,a.principal_id,
                          clock_timestamp()+interval '1 hour'
                     FROM snarg_control.role_grant_requests q
                     CROSS JOIN snarg_control.principals a
                    WHERE q.reason_code='ci_bootstrap'
                      AND a.issuer='ci-broker'
                      AND a.subject IN ('ci-approver-one','ci-approver-two')"""
            )
            cur.execute(
                """INSERT INTO snarg_control.role_grant_episodes
                       (request_id,tenant_id,membership_id,role_id,not_before,expires_at,request_digest)
                   SELECT request_id,tenant_id,membership_id,role_id,not_before,expires_at,request_digest
                     FROM snarg_control.role_grant_requests
                    WHERE reason_code='ci_bootstrap'"""
            )


def make_assertion(cur, challenge, tenant, *, issued_at=None, expires_at=None,
                   audience="snarg-pq-postgresql", issuer="ci-broker",
                   key_id="ci-key", actor_type="human", nonce_override=None,
                   subject_id=None, operation_scope="security.events.read"):
    nonce_hex, pid, xid = challenge
    nonce = bytes.fromhex(nonce_hex if nonce_override is None else nonce_override)
    now = int(time.time())
    issued_at = now if issued_at is None else issued_at
    expires_at = now + 60 if expires_at is None else expires_at
    # The runtime role intentionally cannot read the authority-state table.
    # The disposable CI broker fixture obtains the epoch through its separate
    # privileged control-plane connection, rather than weakening runtime ACLs.
    with psycopg2.connect(**ADMIN) as authority_conn:
        with authority_conn.cursor() as authority_cur:
            authority_cur.execute(
                "SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = %s",
                (tenant,),
            )
            row = authority_cur.fetchone()
    membership_version = int(row[0]) if row else 0

    def field(value):
        encoded = value.encode("utf-8")
        if not encoded or len(encoded) > 0xFFFF:
            raise ValueError("invalid v1 string field")
        return struct.pack("!H", len(encoded)) + encoded

    actor = {"human": 1, "service": 2, "worker": 3}.get(actor_type, 4)
    payload = bytearray(b"SNARGTID")
    payload.extend((1, 1))
    payload.extend(field(tenant))
    payload.extend(field(subject_id or f"ci-user-{tenant}"))
    payload.append(actor)
    payload.extend(field(issuer))
    payload.extend(field(audience))
    payload.extend(field(key_id))
    payload.extend(field(operation_scope))
    payload.extend(struct.pack("!QQIQ", issued_at, expires_at, int(pid), int(xid)))
    payload.extend(nonce)
    payload.extend(struct.pack("!Q", membership_version))
    payload.extend(uuid.uuid4().bytes)
    return bytes(payload)


def establish(conn, signing_key, tenant, *, subject_id=None,
             operation_scope="security.events.read"):
    conn.autocommit = False
    cur = conn.cursor()
    cur.execute("SELECT * FROM snarg_identity.issue_challenge()")
    challenge = cur.fetchone()
    assertion = make_assertion(
        cur, challenge, tenant, subject_id=subject_id,
        operation_scope=operation_scope,
    )
    signature = signing_key.sign(b"SNARG-PQ/TENANT-ASSERTION/v1\x00" + assertion).signature

    # A second backend must not be able to consume a challenge bound to this
    # backend/transaction, even when it receives a valid signed assertion.
    other_role = "snarg_runtime_b" if tenant == "tenant-a" else "snarg_runtime_a"
    other = connect(other_role)
    other.autocommit = False
    other_cur = other.cursor()
    other_cur.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(assertion), Binary(signature)),
    )
    assert other_cur.fetchone()[0] is False, "cross-backend assertion replay was accepted"
    other.rollback()
    other.close()

    cur.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(assertion), Binary(signature)),
    )
    if cur.fetchone()[0] is not True:
        raise AssertionError(f"valid {tenant} assertion rejected")

    # Challenge consumption is single-use within the transaction as well.
    cur.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(assertion), Binary(signature)),
    )
    assert cur.fetchone()[0] is False, "same-transaction duplicate assertion was accepted"
    return cur, assertion, signature



def assert_provisioning_denied(signing_key):
    """A real verified but unprivileged actor, and an unbound caller, cannot provision."""
    unbound = connect("snarg_runtime_a")
    unbound.autocommit = False
    unbound_cur = unbound.cursor()
    unbound_cur.execute("SET LOCAL ROLE snarg_provisioning_runtime")
    try:
        unbound_cur.execute(
            "SELECT snarg_control.provision_tenant_membership(%s,%s,%s)",
            ("ci-broker", "ci-target-tenant-a", "unbound_test"),
        )
        raise AssertionError("provisioning without a verifier binding was accepted")
    except psycopg2.errors.InsufficientPrivilege:
        unbound.rollback()
    unbound.close()

    conn = connect("snarg_runtime_a")
    conn.autocommit = False
    cur = conn.cursor()
    cur.execute("SELECT * FROM snarg_identity.issue_challenge()")
    challenge = cur.fetchone()
    assertion = make_assertion(
        cur, challenge, "tenant-a", subject_id="ci-unprivileged-tenant-a",
        operation_scope="tenant.memberships.provision"
    )
    signature = signing_key.sign(b"SNARG-PQ/TENANT-ASSERTION/v1\x00" + assertion).signature
    cur.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(assertion), Binary(signature)),
    )
    assert cur.fetchone()[0] is True, "valid unprivileged actor assertion was rejected"
    cur.execute("SET LOCAL ROLE snarg_provisioning_runtime")
    try:
        cur.execute(
            "SELECT snarg_control.provision_tenant_membership(%s,%s,%s)",
            ("ci-broker", "ci-denied-target-tenant-a", "unauthorized_test"),
        )
        raise AssertionError("verified actor without provisioning permission was accepted")
    except psycopg2.errors.InsufficientPrivilege:
        conn.rollback()
    else:
        conn.rollback()
    conn.close()



def assert_membership_revocation_serialization(signing_key):
    """An in-flight allow decision must serialize before membership revocation; fresh checks then deny."""
    holder = connect("snarg_runtime_a")
    holder.autocommit = False
    try:
        holder_cur, _, _ = establish(
            holder, signing_key, "tenant-a",
            subject_id="ci-revocation-target-tenant-a",
            operation_scope="tenant.memberships.provision",
        )
        holder_cur.execute("SET LOCAL ROLE snarg_broker_runtime")
        holder_cur.execute(
            "SELECT snarg_control.authorize_current_operation(%s,%s)",
            ("tenant.memberships", "provision"),
        )
        assert holder_cur.fetchone()[0] is True, "active membership should authorize before revocation"
        holder_cur.execute("RESET ROLE")

        revoker = psycopg2.connect(**ADMIN)
        revoker.autocommit = False
        revoker_cur = revoker.cursor()
        try:
            revoker_cur.execute("SET LOCAL lock_timeout = '250ms'")
            try:
                revoker_cur.execute(
                    """UPDATE snarg_control.memberships AS m
                          SET status = 'revoked'
                         FROM snarg_control.principals AS p
                        WHERE p.principal_id = m.principal_id
                          AND m.tenant_id = 'tenant-a'
                          AND p.issuer = 'ci-broker'
                          AND p.subject = 'ci-revocation-target-tenant-a'"""
                )
                raise AssertionError("membership revocation bypassed the in-flight authorization lock")
            except psycopg2.errors.LockNotAvailable:
                revoker.rollback()

            holder.commit()
            revoker_cur.execute(
                """UPDATE snarg_control.memberships AS m
                      SET status = 'revoked'
                     FROM snarg_control.principals AS p
                    WHERE p.principal_id = m.principal_id
                      AND m.tenant_id = 'tenant-a'
                      AND p.issuer = 'ci-broker'
                      AND p.subject = 'ci-revocation-target-tenant-a'"""
            )
            assert revoker_cur.rowcount == 1, "membership revocation did not apply after authorization committed"
            revoker.commit()
        finally:
            revoker.close()

        fresh = connect("snarg_runtime_a")
        try:
            fresh_cur, _, _ = establish(
                fresh, signing_key, "tenant-a",
                subject_id="ci-revocation-target-tenant-a",
                operation_scope="tenant.memberships.provision",
            )
            fresh_cur.execute("SET LOCAL ROLE snarg_broker_runtime")
            fresh_cur.execute(
                "SELECT snarg_control.authorize_current_operation(%s,%s)",
                ("tenant.memberships", "provision"),
            )
            assert fresh_cur.fetchone()[0] is False, "fresh authorization remained allowed after membership revocation"
            fresh.commit()
        finally:
            fresh.close()

        with psycopg2.connect(**ADMIN) as verify_conn:
            with verify_conn.cursor() as verify_cur:
                verify_cur.execute(
                    """SELECT m.status FROM snarg_control.memberships AS m
                         JOIN snarg_control.principals AS p USING (principal_id)
                        WHERE m.tenant_id='tenant-a'
                          AND p.issuer='ci-broker'
                          AND p.subject='ci-revocation-target-tenant-a'"""
                )
                assert verify_cur.fetchone()[0] == "revoked", "revoked membership state was not persisted"
    finally:
        holder.rollback()
        holder.close()



def assert_principal_revocation_serialization(signing_key):
    """A principal revocation must serialize behind an in-flight authorization decision."""
    holder = connect("snarg_runtime_a")
    holder.autocommit = False
    try:
        holder_cur, _, _ = establish(
            holder, signing_key, "tenant-a",
            subject_id="ci-principal-revocation-target-tenant-a",
            operation_scope="tenant.memberships.provision",
        )
        holder_cur.execute("SET LOCAL ROLE snarg_broker_runtime")
        holder_cur.execute(
            "SELECT snarg_control.authorize_current_operation(%s,%s)",
            ("tenant.memberships", "provision"),
        )
        assert holder_cur.fetchone()[0] is True, "active principal should authorize before revocation"
        holder_cur.execute("RESET ROLE")

        revoker = psycopg2.connect(**ADMIN)
        revoker.autocommit = False
        revoker_cur = revoker.cursor()
        try:
            revoker_cur.execute("SET LOCAL lock_timeout = '250ms'")
            try:
                revoker_cur.execute(
                    """UPDATE snarg_control.principals
                          SET status = 'revoked'
                        WHERE issuer = 'ci-broker'
                          AND subject = 'ci-principal-revocation-target-tenant-a'"""
                )
                raise AssertionError("principal revocation bypassed the in-flight authorization lock")
            except psycopg2.errors.LockNotAvailable:
                revoker.rollback()

            holder.commit()
            revoker_cur.execute(
                """UPDATE snarg_control.principals
                      SET status = 'revoked'
                    WHERE issuer = 'ci-broker'
                      AND subject = 'ci-principal-revocation-target-tenant-a'"""
            )
            assert revoker_cur.rowcount == 1, "principal revocation did not apply after authorization committed"
            revoker.commit()
        finally:
            revoker.close()

        fresh = connect("snarg_runtime_a")
        try:
            fresh_cur, _, _ = establish(
                fresh, signing_key, "tenant-a",
                subject_id="ci-principal-revocation-target-tenant-a",
                operation_scope="tenant.memberships.provision",
            )
            fresh_cur.execute("SET LOCAL ROLE snarg_broker_runtime")
            fresh_cur.execute(
                "SELECT snarg_control.authorize_current_operation(%s,%s)",
                ("tenant.memberships", "provision"),
            )
            assert fresh_cur.fetchone()[0] is False, "fresh authorization remained allowed after principal revocation"
            fresh.commit()
        finally:
            fresh.close()

        with psycopg2.connect(**ADMIN) as verify_conn:
            with verify_conn.cursor() as verify_cur:
                verify_cur.execute(
                    """SELECT status FROM snarg_control.principals
                        WHERE issuer='ci-broker'
                          AND subject='ci-principal-revocation-target-tenant-a'"""
                )
                assert verify_cur.fetchone()[0] == "revoked", "revoked principal state was not persisted"
    finally:
        holder.rollback()
        holder.close()


def assert_provisioning_revocation_serialization(signing_key):
    """A catalogue permission revocation must wait for an authorized provision transaction."""
    holder = connect("snarg_runtime_a")
    holder.autocommit = False
    try:
        holder_cur, _, _ = establish(
            holder, signing_key, "tenant-a",
            operation_scope="tenant.memberships.provision",
        )

        # Exercise the public authorization decision itself, not only the
        # provisioning function's internal authorization/locking path.
        holder_cur.execute("SET LOCAL ROLE snarg_broker_runtime")
        holder_cur.execute(
            "SELECT snarg_control.authorize_current_operation(%s,%s)",
            ("tenant.memberships", "provision"),
        )
        assert holder_cur.fetchone()[0] is True, (
            "catalogue permission should authorize before concurrent revocation"
        )
        holder_cur.execute("SELECT pg_current_xact_id()::text")
        decision_xid = holder_cur.fetchone()[0]
        holder_cur.execute("RESET ROLE")

        holder_cur.execute("SET LOCAL ROLE snarg_provisioning_runtime")
        holder_cur.execute(
            "SELECT snarg_control.provision_tenant_membership(%s,%s,%s)",
            ("ci-broker", "ci-race-target-tenant-a", "concurrency_lock_test"),
        )
        raced_membership_id = holder_cur.fetchone()[0]
        holder_cur.execute("RESET ROLE")

        revoker = psycopg2.connect(**ADMIN)
        revoker.autocommit = False
        revoker_cur = revoker.cursor()
        try:
            # The role-permission trigger advances catalogue_state. The
            # provisioner holds FOR SHARE on that row until holder commits.
            revoker_cur.execute("SET LOCAL lock_timeout = '250ms'")
            try:
                revoker_cur.execute(
                    """DELETE FROM snarg_control.role_permissions rp
                       USING snarg_control.roles r,
                             snarg_control.permissions p
                       WHERE rp.role_id = r.role_id
                         AND rp.permission_id = p.permission_id
                         AND r.role_key = 'ci.membership.admin'
                         AND p.resource_key = 'tenant.memberships'
                         AND p.action_key = 'provision'"""
                )
                raise AssertionError(
                    "permission revocation bypassed the in-flight provisioning lock"
                )
            except psycopg2.errors.LockNotAvailable:
                revoker.rollback()

            holder.commit()
            revoker_cur.execute(
                """DELETE FROM snarg_control.role_permissions rp
                   USING snarg_control.roles r,
                         snarg_control.permissions p
                   WHERE rp.role_id = r.role_id
                     AND rp.permission_id = p.permission_id
                     AND r.role_key = 'ci.membership.admin'
                     AND p.resource_key = 'tenant.memberships'
                     AND p.action_key = 'provision'"""
            )
            assert revoker_cur.rowcount == 1, (
                "permission revocation did not apply after provisioning committed"
            )
            revoker.commit()
        finally:
            revoker.close()

        with psycopg2.connect(**ADMIN) as verify_conn:
            with verify_conn.cursor() as verify_cur:
                verify_cur.execute(
                    """SELECT count(*) FROM snarg_control.memberships
                       WHERE membership_id = %s AND tenant_id = 'tenant-a'
                         AND status = 'active'""",
                    (raced_membership_id,),
                )
                assert verify_cur.fetchone()[0] == 1, (
                    "provisioning did not commit before the serialized revocation"
                )
                verify_cur.execute(
                    """SELECT tenant_id, status
                         FROM snarg_control.memberships
                        WHERE principal_id = (
                            SELECT principal_id FROM snarg_control.principals
                             WHERE issuer='ci-broker'
                               AND subject='ci-race-target-tenant-a'
                        )
                        ORDER BY tenant_id"""
                )
                assert verify_cur.fetchall() == [
                    ("tenant-a", "active"), ("tenant-b", "active")
                ], "tenant-a provisioning modified the target's tenant-b membership"
                verify_cur.execute(
                    """SELECT d.catalogue_version, c.catalogue_version
                         FROM snarg_control.authorization_decisions AS d
                         CROSS JOIN snarg_control.catalogue_state AS c
                        WHERE d.transaction_id = %s
                          AND d.tenant_id = 'tenant-a'
                          AND d.resource_key = 'tenant.memberships'
                          AND d.action_key = 'provision'
                        ORDER BY d.decision_id DESC
                        LIMIT 1""",
                    (decision_xid,),
                )
                decision_version, current_version = verify_cur.fetchone()
                assert current_version > decision_version, (
                    "catalogue revocation did not advance beyond the in-flight "
                    "authorization decision's version snapshot"
                )
    finally:
        holder.rollback()
        holder.close()



def assert_concurrent_duplicate_provisioning(signing_key):
    """Serialize competing provisioners; only one live episode and audit event may commit."""
    first = connect("snarg_runtime_a")
    second = connect("snarg_runtime_a")
    try:
        first_cur, _, _ = establish(first, signing_key, "tenant-a")
        second_cur, _, _ = establish(second, signing_key, "tenant-a")

        first_cur.execute("SET LOCAL ROLE snarg_provisioning_runtime")
        first_cur.execute(
            "SELECT snarg_control.provision_tenant_membership(%s,%s,%s)",
            ("ci-broker", "ci-concurrent-target-tenant-a", "concurrent_first"),
        )
        first_membership_id = first_cur.fetchone()[0]
        first_cur.execute("RESET ROLE")

        # The second transaction has its own verifier-created identity binding.
        # It must wait on the target-principal row lock, not race the live-episode
        # check and create a second membership.
        second_cur.execute("SET LOCAL lock_timeout = '250ms'")
        second_cur.execute("SET LOCAL ROLE snarg_provisioning_runtime")
        try:
            second_cur.execute(
                "SELECT snarg_control.provision_tenant_membership(%s,%s,%s)",
                ("ci-broker", "ci-concurrent-target-tenant-a", "concurrent_second"),
            )
            raise AssertionError("concurrent duplicate provisioning unexpectedly succeeded")
        except psycopg2.errors.LockNotAvailable:
            second.rollback()

        first.commit()

        # Retry after the winner commits. The loser must see the live episode
        # and fail with the documented uniqueness error, without another audit.
        second_cur, _, _ = establish(second, signing_key, "tenant-a")
        second_cur.execute("SET LOCAL ROLE snarg_provisioning_runtime")
        try:
            second_cur.execute(
                "SELECT snarg_control.provision_tenant_membership(%s,%s,%s)",
                ("ci-broker", "ci-concurrent-target-tenant-a", "concurrent_retry"),
            )
            raise AssertionError("retry created a duplicate live membership")
        except psycopg2.errors.UniqueViolation:
            second.rollback()

        with psycopg2.connect(**ADMIN) as verify_conn:
            with verify_conn.cursor() as verify_cur:
                verify_cur.execute(
                    """SELECT m.membership_id, count(a.target_id)
                         FROM snarg_control.memberships m
                         JOIN snarg_control.principals p ON p.principal_id=m.principal_id
                         LEFT JOIN snarg_control.authority_audit a
                           ON a.tenant_id=m.tenant_id
                          AND a.target_id=m.membership_id::text
                          AND a.event_type='tenant.membership.provisioned'
                        WHERE m.tenant_id='tenant-a'
                          AND p.issuer='ci-broker'
                          AND p.subject='ci-concurrent-target-tenant-a'
                          AND m.status='active'
                        GROUP BY m.membership_id"""
                )
                rows = verify_cur.fetchall()
                assert rows == [(first_membership_id, 1)], (
                    "concurrent provisioning must leave exactly one live membership "
                    f"and one matching audit event; observed={rows!r}"
                )
    finally:
        first.rollback()
        second.rollback()
        first.close()
        second.close()



def assert_signed_rejected(signing_key, tenant, **claim_overrides):
    """A correctly signed but policy-invalid assertion must fail closed."""
    conn = connect("snarg_runtime_a")
    conn.autocommit = False
    cur = conn.cursor()
    cur.execute("SELECT * FROM snarg_identity.issue_challenge()")
    challenge = cur.fetchone()
    assertion = make_assertion(cur, challenge, tenant, **claim_overrides)
    signature = signing_key.sign(b"SNARG-PQ/TENANT-ASSERTION/v1\x00" + assertion).signature
    cur.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(assertion), Binary(signature)),
    )
    accepted = cur.fetchone()[0]
    conn.rollback()
    conn.close()
    assert accepted is False, f"invalid signed claims were accepted: {claim_overrides}"



def assert_concurrent_role_grant_lifecycle(signing_key):
    """Race two independently verified sessions through activation and revocation APIs."""
    # Disposable CI-only fixture: two operator principals receive effective
    # immutable grants; both are delegated the exact target role.
    with psycopg2.connect(**ADMIN) as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO snarg_control.principals(issuer,subject,principal_type,status)
                VALUES ('ci-broker','ci-grant-operator-one','human','active'),
                       ('ci-broker','ci-grant-operator-two','human','active'),
                       ('ci-broker','ci-grant-race-target','human','active')
            """)
            cur.execute("""
                INSERT INTO snarg_control.memberships(tenant_id,principal_id,status)
                SELECT 'tenant-a',principal_id,'active'
                  FROM snarg_control.principals
                 WHERE issuer='ci-broker'
                   AND subject IN ('ci-grant-operator-one','ci-grant-operator-two',
                                   'ci-grant-race-target')
            """)
            cur.execute("""
                INSERT INTO snarg_control.roles(role_key,status,catalog_version)
                VALUES ('ci.role-grant-operator','active',1),
                       ('ci.concurrent.reader','active',1)
            """)
            cur.execute("""
                INSERT INTO snarg_control.permissions(resource_key,action_key,status,catalog_version)
                VALUES ('tenant.role_grants','approve','active',1),
                       ('tenant.role_grants','activate','active',1),
                       ('tenant.role_grants','revoke','active',1),
                       ('security.concurrent','read','active',1)
                ON CONFLICT (resource_key,action_key) DO NOTHING
            """)
            cur.execute("""
                INSERT INTO snarg_control.role_permissions(role_id,permission_id)
                SELECT r.role_id,p.permission_id
                  FROM snarg_control.roles r
                  CROSS JOIN snarg_control.permissions p
                 WHERE (r.role_key='ci.role-grant-operator'
                        AND p.resource_key='tenant.role_grants'
                        AND p.action_key IN ('approve','activate','revoke'))
                    OR (r.role_key='ci.concurrent.reader'
                        AND p.resource_key='security.concurrent'
                        AND p.action_key='read')
                ON CONFLICT DO NOTHING
            """)
            # Fixture-only bootstrap: seed the operators' effective grants.
            cur.execute("""
                INSERT INTO snarg_control.role_grant_requests
                    (tenant_id,membership_id,role_id,requester_principal_id,
                     request_digest,not_before,expires_at,reason_code)
                SELECT m.tenant_id,m.membership_id,r.role_id,requester.principal_id,
                       CASE p.subject WHEN 'ci-grant-operator-one'
                            THEN decode(repeat('c1',32),'hex')
                            ELSE decode(repeat('c2',32),'hex') END,
                       clock_timestamp()-interval '1 minute',
                       clock_timestamp()+interval '1 day','ci_grant_race_bootstrap'
                  FROM snarg_control.memberships m
                  JOIN snarg_control.principals p ON p.principal_id=m.principal_id
                  JOIN snarg_control.roles r ON r.role_key='ci.role-grant-operator'
                  JOIN snarg_control.principals requester
                    ON requester.issuer='ci-broker'
                   AND requester.subject='ci-user-tenant-a'
                 WHERE m.tenant_id='tenant-a'
                   AND p.issuer='ci-broker'
                   AND p.subject IN ('ci-grant-operator-one','ci-grant-operator-two')
            """)
            cur.execute("""
                INSERT INTO snarg_control.role_grant_approvals
                    (request_id,request_digest,approver_principal_id,approval_expires_at)
                SELECT q.request_id,q.request_digest,a.principal_id,
                       clock_timestamp()+interval '1 hour'
                  FROM snarg_control.role_grant_requests q
                  CROSS JOIN snarg_control.principals a
                 WHERE q.reason_code='ci_grant_race_bootstrap'
                   AND a.issuer='ci-broker'
                   AND a.subject IN ('ci-approver-one','ci-approver-two')
            """)
            cur.execute("""
                INSERT INTO snarg_control.role_grant_episodes
                    (request_id,tenant_id,membership_id,role_id,not_before,expires_at,request_digest)
                SELECT request_id,tenant_id,membership_id,role_id,not_before,expires_at,request_digest
                  FROM snarg_control.role_grant_requests
                 WHERE reason_code='ci_grant_race_bootstrap'
            """)
            # Two exact, live delegations authorize the target role.
            cur.execute("""
                INSERT INTO snarg_control.tenant_role_delegations
                    (tenant_id,grantor_membership_id,role_id,delegated_by_principal_id,policy_version)
                SELECT m.tenant_id,m.membership_id,r.role_id,requester.principal_id,1
                  FROM snarg_control.memberships m
                  JOIN snarg_control.principals p ON p.principal_id=m.principal_id
                  JOIN snarg_control.roles r ON r.role_key='ci.concurrent.reader'
                  JOIN snarg_control.principals requester
                    ON requester.issuer='ci-broker'
                   AND requester.subject='ci-user-tenant-a'
                 WHERE m.tenant_id='tenant-a'
                   AND p.issuer='ci-broker'
                   AND p.subject IN ('ci-grant-operator-one','ci-grant-operator-two')
            """)
            cur.execute("""
                INSERT INTO snarg_control.role_grant_requests
                    (tenant_id,membership_id,role_id,requester_principal_id,
                     request_digest,not_before,expires_at,reason_code)
                SELECT m.tenant_id,m.membership_id,r.role_id,requester.principal_id,
                       decode(repeat('d1',32),'hex'),clock_timestamp(),
                       clock_timestamp()+interval '1 day','ci_concurrent_activation'
                  FROM snarg_control.memberships m
                  JOIN snarg_control.principals target ON target.principal_id=m.principal_id
                  JOIN snarg_control.roles r ON r.role_key='ci.concurrent.reader'
                  JOIN snarg_control.principals requester
                    ON requester.issuer='ci-broker'
                   AND requester.subject='ci-user-tenant-a'
                 WHERE m.tenant_id='tenant-a'
                   AND target.issuer='ci-broker'
                   AND target.subject='ci-grant-race-target'
                RETURNING request_id
            """)
            request_id = cur.fetchone()[0]
            cur.execute("""
                INSERT INTO snarg_control.role_grant_approvals
                    (request_id,request_digest,approver_principal_id,approval_expires_at)
                SELECT %s,decode(repeat('d1',32),'hex'),p.principal_id,
                       clock_timestamp()+interval '1 hour'
                  FROM snarg_control.principals p
                 WHERE p.issuer='ci-broker'
                   AND p.subject IN ('ci-grant-operator-one','ci-grant-operator-two')
            """, (request_id,))
            cur.execute("""
                SELECT authorization_epoch FROM snarg_control.tenant_authority_state
                 WHERE tenant_id='tenant-a'
            """)
            epoch_before_activation = cur.fetchone()[0]

    def race_api(
        subjects, statement, args, label, operation_scope,
        stale_authority_message=None,
    ):
        barrier = __import__("threading").Barrier(2)
        outcomes = []
        outcome_lock = __import__("threading").Lock()

        def worker(subject, suffix):
            conn = connect("snarg_runtime_a")
            try:
                cur, _, _ = establish(
                    conn, signing_key, "tenant-a", subject_id=subject,
                    operation_scope=operation_scope,
                )
                cur.execute("SET LOCAL lock_timeout = '5s'")
                cur.execute("SET LOCAL statement_timeout = '10s'")
                cur.execute("SET LOCAL ROLE snarg_broker_runtime")
                barrier.wait(timeout=10)
                cur.execute(statement, args(suffix))
                value = cur.fetchone()[0]
                conn.commit()
                result = ("success", value, suffix)
            except psycopg2.errors.UniqueViolation as exc:
                conn.rollback()
                result = ("duplicate", exc.pgcode, suffix)
            except psycopg2.errors.InsufficientPrivilege as exc:
                conn.rollback()
                message = str(exc).split("\nCONTEXT:", 1)[0].strip()
                result = ("stale_authority", message, suffix)
            except Exception as exc:
                conn.rollback()
                result = ("error", repr(exc), suffix)
            finally:
                conn.close()
            with outcome_lock:
                outcomes.append(result)

        import threading
        threads = [
            threading.Thread(target=worker, args=(subjects[0], "one")),
            threading.Thread(target=worker, args=(subjects[1], "two")),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
        assert all(not thread.is_alive() for thread in threads), f"{label} race timed out"
        successes = [item for item in outcomes if item[0] == "success"]
        losers = [item for item in outcomes if item[0] in ("duplicate", "stale_authority")]
        assert len(successes) == 1 and len(losers) == 1 and len(outcomes) == 2, (
            f"{label} race must have one committed winner and one rejected loser: {outcomes!r}"
        )
        if losers[0][0] == "stale_authority":
            assert stale_authority_message is not None and losers[0][1] == stale_authority_message, (
                f"{label} race was rejected for an unexpected authorization reason: {losers[0]!r}"
            )
        return successes[0]

    activation_winner = race_api(
        ("ci-grant-operator-one", "ci-grant-operator-two"),
        "SELECT snarg_control.activate_role_grant(%s,%s,%s)",
        lambda suffix: (request_id, bytes.fromhex("d1" * 32),
                        "ci-race-activate-" + suffix),
        "activation", "tenant.role_grants.activate",
        "verified actor lacks role-grant activation authority",
    )
    grant_episode_id = activation_winner[1]

    with psycopg2.connect(**ADMIN) as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT count(*) FROM snarg_control.role_grant_episodes
                 WHERE request_id=%s
            """, (request_id,))
            assert cur.fetchone()[0] == 1, "activation race created more than one grant episode"
            cur.execute("""
                SELECT count(*) FROM snarg_control.authority_audit
                 WHERE event_type='role_grant.activated'
                   AND target_id=%s
                   AND correlation_id IN ('ci-race-activate-one','ci-race-activate-two')
            """, (str(grant_episode_id),))
            assert cur.fetchone()[0] == 1, "activation race did not create exactly one audit event"
            cur.execute("""
                SELECT authorization_epoch FROM snarg_control.tenant_authority_state
                 WHERE tenant_id='tenant-a'
            """)
            epoch_after_activation = cur.fetchone()[0]
            assert epoch_after_activation == epoch_before_activation + 1, (
                "activation race must increment the tenant epoch exactly once"
            )

    revocation_winner = race_api(
        ("ci-grant-operator-one", "ci-grant-operator-two"),
        "SELECT snarg_control.revoke_role_grant(%s,%s,%s)",
        lambda suffix: (grant_episode_id, "ci_concurrent_race",
                        "ci-race-revoke-" + suffix),
        "revocation", "tenant.role_grants.revoke",
        "verified actor lacks role-grant revocation authority",
    )

    with psycopg2.connect(**ADMIN) as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT count(*) FROM snarg_control.role_grant_revocations
                 WHERE grant_episode_id=%s
            """, (grant_episode_id,))
            assert cur.fetchone()[0] == 1, "revocation race created more than one revocation"
            cur.execute("""
                SELECT count(*) FROM snarg_control.authority_audit
                 WHERE event_type='role_grant.revoked'
                   AND target_id=%s
                   AND correlation_id IN ('ci-race-revoke-one','ci-race-revoke-two')
            """, (str(grant_episode_id),))
            assert cur.fetchone()[0] == 1, "revocation race did not create exactly one audit event"
            cur.execute("""
                SELECT authorization_epoch FROM snarg_control.tenant_authority_state
                 WHERE tenant_id='tenant-a'
            """)
            epoch_after_revocation = cur.fetchone()[0]
            assert epoch_after_revocation == epoch_after_activation + 1, (
                "revocation race must increment the tenant epoch exactly once"
            )

    # Race activation against revocation of one approver's exact delegation.
    # The tenant epoch lock must serialize these operations: activation either
    # commits before revocation, or observes the revocation and is denied.
    with psycopg2.connect(**ADMIN) as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO snarg_control.role_grant_requests
                    (tenant_id,membership_id,role_id,requester_principal_id,
                     request_digest,not_before,expires_at,reason_code)
                SELECT m.tenant_id,m.membership_id,r.role_id,requester.principal_id,
                       decode(repeat('e1',32),'hex'),clock_timestamp(),
                       clock_timestamp()+interval '1 day','ci_delegation_revocation_race'
                  FROM snarg_control.memberships m
                  JOIN snarg_control.principals target ON target.principal_id=m.principal_id
                  JOIN snarg_control.roles r ON r.role_key='ci.concurrent.reader'
                  JOIN snarg_control.principals requester
                    ON requester.issuer='ci-broker'
                   AND requester.subject='ci-user-tenant-a'
                 WHERE m.tenant_id='tenant-a'
                   AND target.issuer='ci-broker'
                   AND target.subject='ci-grant-race-target'
                RETURNING request_id
            """)
            delegation_race_request_id = cur.fetchone()[0]
            cur.execute("""
                INSERT INTO snarg_control.role_grant_approvals
                    (request_id,request_digest,approver_principal_id,approval_expires_at)
                SELECT %s,decode(repeat('e1',32),'hex'),p.principal_id,
                       clock_timestamp()+interval '1 hour'
                  FROM snarg_control.principals p
                 WHERE p.issuer='ci-broker'
                   AND p.subject IN ('ci-grant-operator-one','ci-grant-operator-two')
            """, (delegation_race_request_id,))
            cur.execute("""
                SELECT d.delegation_id
                  FROM snarg_control.tenant_role_delegations d
                  JOIN snarg_control.memberships m
                    ON m.membership_id=d.grantor_membership_id
                  JOIN snarg_control.principals p ON p.principal_id=m.principal_id
                 WHERE d.tenant_id='tenant-a'
                   AND d.role_id=(SELECT role_id FROM snarg_control.roles
                                   WHERE role_key='ci.concurrent.reader')
                   AND p.issuer='ci-broker'
                   AND p.subject='ci-grant-operator-one'
                   AND d.delegated_by_principal_id=(
                       SELECT principal_id FROM snarg_control.principals
                        WHERE issuer='ci-broker' AND subject='ci-user-tenant-a')
                   AND NOT EXISTS (
                       SELECT 1 FROM snarg_control.tenant_role_delegation_revocations x
                        WHERE x.delegation_id=d.delegation_id)
                 LIMIT 1
            """)
            delegation_to_revoke = cur.fetchone()[0]
            cur.execute("""
                SELECT authorization_epoch FROM snarg_control.tenant_authority_state
                 WHERE tenant_id='tenant-a'
            """)
            epoch_before_delegation_race = cur.fetchone()[0]

    barrier = __import__("threading").Barrier(2)
    race_outcomes = []
    race_lock = __import__("threading").Lock()

    def activation_vs_delegation_revocation():
        def activate():
            conn = connect("snarg_runtime_a")
            try:
                cur, _, _ = establish(
                    conn, signing_key, "tenant-a",
                    subject_id="ci-grant-operator-one",
                    operation_scope="tenant.role_grants.activate")
                cur.execute("SET LOCAL lock_timeout = '8s'")
                cur.execute("SET LOCAL statement_timeout = '12s'")
                cur.execute("SET LOCAL ROLE snarg_broker_runtime")
                barrier.wait(timeout=10)
                cur.execute(
                    "SELECT snarg_control.activate_role_grant(%s,%s,%s)",
                    (delegation_race_request_id, bytes.fromhex("e1" * 32),
                     "ci-delegation-race-activate"),
                )
                value = cur.fetchone()[0]
                conn.commit()
                outcome = ("activated", value)
            except psycopg2.errors.InsufficientPrivilege:
                conn.rollback()
                outcome = ("denied", None)
            except Exception as exc:
                conn.rollback()
                outcome = ("error", repr(exc))
            finally:
                conn.close()
            with race_lock:
                race_outcomes.append(("activation", outcome))

        def revoke_delegation():
            conn = connect("snarg_runtime_a")
            try:
                cur, _, _ = establish(
                    conn, signing_key, "tenant-a",
                    subject_id="ci-user-tenant-a",
                    operation_scope="tenant.role_grants.delegate")
                cur.execute("SET LOCAL lock_timeout = '8s'")
                cur.execute("SET LOCAL statement_timeout = '12s'")
                cur.execute("SET LOCAL ROLE snarg_broker_runtime")
                barrier.wait(timeout=10)
                cur.execute(
                    "SELECT snarg_control.revoke_role_delegation(%s,%s,%s)",
                    (delegation_to_revoke, "ci_concurrency_probe",
                     "ci-delegation-race-revoke"),
                )
                value = cur.fetchone()[0]
                conn.commit()
                outcome = ("revoked", value)
            except Exception as exc:
                conn.rollback()
                outcome = ("error", repr(exc))
            finally:
                conn.close()
            with race_lock:
                race_outcomes.append(("delegation_revocation", outcome))

        import threading
        threads = [
            threading.Thread(target=activate),
            threading.Thread(target=revoke_delegation),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=25)
        assert all(not thread.is_alive() for thread in threads), (
            "activation/delegation-revocation serialization timed out"
        )

    activation_vs_delegation_revocation()
    activation_outcome = next(value for name, value in race_outcomes if name == "activation")
    revocation_outcome = next(
        value for name, value in race_outcomes if name == "delegation_revocation")
    assert revocation_outcome[0] == "revoked", (
        f"delegation revocation race failed: {race_outcomes!r}")
    assert activation_outcome[0] in ("activated", "denied"), (
        f"activation/delegation race had unexpected outcome: {race_outcomes!r}")

    with psycopg2.connect(**ADMIN) as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT count(*) FROM snarg_control.tenant_role_delegation_revocations
                 WHERE delegation_id=%s
            """, (delegation_to_revoke,))
            assert cur.fetchone()[0] == 1, "delegation race did not persist exactly one revocation"
            cur.execute("""
                SELECT count(*) FROM snarg_control.authority_audit
                 WHERE event_type='role_delegation.revoked'
                   AND target_id=%s
                   AND correlation_id='ci-delegation-race-revoke'
            """, (str(delegation_to_revoke),))
            assert cur.fetchone()[0] == 1, "delegation race revocation audit missing"
            cur.execute("""
                SELECT count(*) FROM snarg_control.role_grant_episodes
                 WHERE request_id=%s
            """, (delegation_race_request_id,))
            episode_count = cur.fetchone()[0]
            cur.execute("""
                SELECT count(*) FROM snarg_control.authority_audit
                 WHERE event_type='role_grant.activated'
                   AND correlation_id='ci-delegation-race-activate'
            """)
            activation_audit_count = cur.fetchone()[0]
            expected_episodes = 1 if activation_outcome[0] == "activated" else 0
            assert episode_count == expected_episodes, (
                "activation race episode does not match serialized outcome")
            assert activation_audit_count == expected_episodes, (
                "activation race audit does not match serialized outcome")
            cur.execute("""
                SELECT authorization_epoch FROM snarg_control.tenant_authority_state
                 WHERE tenant_id='tenant-a'
            """)
            epoch_after_delegation_race = cur.fetchone()[0]
            expected_epoch = epoch_before_delegation_race + 1 + expected_episodes
            assert epoch_after_delegation_race == expected_epoch, (
                "delegation/activation race epoch count does not match committed mutations")

    print("PASS: two-session competing grant activation/revocation and activation-versus-delegation-revocation serialization")

def main():
    signing_key = SigningKey.generate()
    provision(signing_key)

    # Distinct database LOGIN principals, not SET ROLE or a caller-controlled GUC.
    a = connect("snarg_runtime_a")
    cur_a, assertion_a, signature_a = establish(a, signing_key, "tenant-a")
    # Exercise the real verifier-created binding through the isolated
    # provisioning runtime. No test code writes snarg_identity.bindings.
    cur_a.execute("SET LOCAL ROLE snarg_provisioning_runtime")
    cur_a.execute(
        "SELECT snarg_control.provision_tenant_membership(%s,%s,%s)",
        ("ci-broker", "ci-target-tenant-a", "verified_ci_test"),
    )
    provisioned_membership_id = cur_a.fetchone()[0]
    cur_a.execute("RESET ROLE")
    # The administrator connection cannot observe the membership or audit row
    # until the verifier-bound provisioning transaction commits. Commit here,
    # then establish a fresh transaction-bound identity for the RLS checks below.
    a.commit()
    with psycopg2.connect(**ADMIN) as authority_conn:
        with authority_conn.cursor() as authority_cur:
            authority_cur.execute(
                """SELECT m.membership_id, count(mr.role_id)
                     FROM snarg_control.memberships m
                     JOIN snarg_control.principals p ON p.principal_id=m.principal_id
                     LEFT JOIN snarg_control.membership_roles mr
                       ON mr.tenant_id=m.tenant_id AND mr.membership_id=m.membership_id
                    WHERE m.tenant_id='tenant-a' AND p.issuer='ci-broker'
                      AND p.subject='ci-target-tenant-a'
                    GROUP BY m.membership_id"""
            )
            provisioned_rows = authority_cur.fetchall()
            assert (
                provisioned_rows == [(provisioned_membership_id, 0)]
            ), (
                "verified provisioning must create exactly one membership without "
                f"default roles; returned_id={provisioned_membership_id!r}, "
                f"observed_rows={provisioned_rows!r}"
            )
            authority_cur.execute(
                """SELECT count(*) FROM snarg_control.authority_audit
                    WHERE tenant_id='tenant-a' AND actor_issuer='ci-broker'
                      AND actor_subject='ci-user-tenant-a'
                      AND event_type='tenant.membership.provisioned'
                      AND target_id=%s AND reason_code='verified_ci_test'""",
                (str(provisioned_membership_id),),
            )
            assert (
                authority_cur.fetchone()[0] == 1
            ), "verifier-derived actor audit event missing"
    assert_provisioning_denied(signing_key)
    cur_a, _, _ = establish(a, signing_key, "tenant-a")
    cur_a.execute("SELECT tenant_id, record_id FROM snarg_identity.tenant_records ORDER BY record_id")
    rows_a = cur_a.fetchall()
    assert rows_a == [("tenant-a", "a-1")], rows_a

    # RLS must protect writes as well as reads. Cross-tenant UPDATE/DELETE
    # silently affect no rows; a forged tenant_id on INSERT is rejected.
    cur_a.execute(
        "UPDATE snarg_identity.tenant_records SET payload='tampered' WHERE tenant_id='tenant-b'"
    )
    assert cur_a.rowcount == 0, "cross-tenant UPDATE reached another tenant"
    cur_a.execute(
        "DELETE FROM snarg_identity.tenant_records WHERE tenant_id='tenant-b'"
    )
    assert cur_a.rowcount == 0, "cross-tenant DELETE reached another tenant"
    cur_a.execute("SAVEPOINT reject_cross_tenant_insert")
    try:
        cur_a.execute(
            "INSERT INTO snarg_identity.tenant_records(tenant_id,record_id,payload) "
            "VALUES ('tenant-b','forged','must be rejected')"
        )
        raise AssertionError("cross-tenant INSERT was accepted")
    except psycopg2.errors.InsufficientPrivilege:
        cur_a.execute("ROLLBACK TO SAVEPOINT reject_cross_tenant_insert")
    cur_a.execute("RELEASE SAVEPOINT reject_cross_tenant_insert")

    # Runtime principals cannot read the protected trust registry.
    cur_a.execute("SAVEPOINT reject_trust_registry_read")
    try:
        cur_a.execute("SELECT * FROM snarg_identity.trusted_keys")
        raise AssertionError("runtime role read the protected key registry")
    except psycopg2.errors.InsufficientPrivilege:
        cur_a.execute("ROLLBACK TO SAVEPOINT reject_trust_registry_read")
    cur_a.execute("RELEASE SAVEPOINT reject_trust_registry_read")

    # Runtime principals must not read the challenge or verified-binding stores.
    for table in ("challenges", "bindings"):
        savepoint = "reject_" + table + "_read"
        cur_a.execute("SAVEPOINT " + savepoint)
        try:
            cur_a.execute("SELECT * FROM snarg_identity." + table)
            raise AssertionError("runtime role read protected " + table)
        except psycopg2.errors.InsufficientPrivilege:
            cur_a.execute("ROLLBACK TO SAVEPOINT " + savepoint)
        cur_a.execute("RELEASE SAVEPOINT " + savepoint)

    # Runtime principals must not mutate identity authority or its state.
    protected_mutations = [
        ("INSERT INTO snarg_identity.trusted_keys(key_id,issuer,public_key) VALUES ('evil','evil',decode(repeat('00',32),'hex'))", "trust-anchor INSERT"),
        ("UPDATE snarg_identity.trusted_keys SET active=false", "trust-anchor UPDATE"),
        ("DELETE FROM snarg_identity.trusted_keys", "trust-anchor DELETE"),
        ("INSERT INTO snarg_identity.challenges(nonce,backend_pid,transaction_id) VALUES (decode(repeat('11',32),'hex'),pg_backend_pid(),'1')", "challenge INSERT"),
        ("UPDATE snarg_identity.challenges SET consumed=true", "challenge UPDATE"),
        ("DELETE FROM snarg_identity.challenges", "challenge DELETE"),
        ("INSERT INTO snarg_identity.bindings(backend_pid,transaction_id,tenant_id,subject_id,actor_type,issuer) VALUES (pg_backend_pid(),'1','tenant-b','forged','human','forged')", "binding INSERT"),
        ("UPDATE snarg_identity.bindings SET tenant_id='tenant-b'", "binding UPDATE"),
        ("DELETE FROM snarg_identity.bindings", "binding DELETE"),
    ]
    for statement, label in protected_mutations:
        cur_a.execute("SAVEPOINT reject_" + label.replace(" ", "_").replace("-", "_"))
        try:
            cur_a.execute(statement)
            raise AssertionError("runtime role performed protected " + label)
        except psycopg2.errors.InsufficientPrivilege:
            cur_a.execute("ROLLBACK TO SAVEPOINT reject_" + label.replace(" ", "_").replace("-", "_"))
        cur_a.execute("RELEASE SAVEPOINT reject_" + label.replace(" ", "_").replace("-", "_"))

    # Runtime principals must not replace privileged functions, assume the
    # NOLOGIN owner role, or create roles of their own.
    privilege_escalation = [
        ("ALTER FUNCTION snarg_identity.current_tenant_id() OWNER TO snarg_runtime_a", "alter helper ownership"),
        ("CREATE OR REPLACE FUNCTION snarg_identity.current_tenant_id() RETURNS text LANGUAGE sql AS 'SELECT ''tenant-b'''", "replace security helper"),
        ("SET ROLE snarg_identity_owner", "assume identity owner"),
        ("CREATE ROLE snarg_escalation_probe", "create database role"),
    ]
    for statement, label in privilege_escalation:
        cur_a.execute("SAVEPOINT reject_escalation_" + label.replace(" ", "_").replace("-", "_"))
        try:
            cur_a.execute(statement)
            raise AssertionError("runtime role could " + label)
        except (psycopg2.errors.InsufficientPrivilege, psycopg2.errors.InvalidAuthorizationSpecification):
            cur_a.execute("ROLLBACK TO SAVEPOINT reject_escalation_" + label.replace(" ", "_").replace("-", "_"))
        cur_a.execute("RELEASE SAVEPOINT reject_escalation_" + label.replace(" ", "_").replace("-", "_"))

    cur_a.execute("SET LOCAL aegis.tenant_id = 'tenant-b'")
    cur_a.execute("SELECT tenant_id, record_id FROM snarg_identity.tenant_records")
    assert cur_a.fetchall() == [("tenant-a", "a-1")], "legacy GUC changed verified tenant"
    a.commit()

    # Reuse the same authenticated connection for a new tenant transaction.
    # The broker-signed assertion, not residual session state, selects tenant B.
    a.autocommit = False
    cur_a = a.cursor()
    cur_a.execute("SELECT * FROM snarg_identity.issue_challenge()")
    challenge_b = cur_a.fetchone()
    assertion_b = make_assertion(cur_a, challenge_b, "tenant-b")
    signature_b = signing_key.sign(b"SNARG-PQ/TENANT-ASSERTION/v1\x00" + assertion_b).signature
    cur_a.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(assertion_b), Binary(signature_b)),
    )
    assert cur_a.fetchone()[0] is True, "same-connection tenant switch was rejected"
    cur_a.execute("SELECT tenant_id, record_id FROM snarg_identity.tenant_records")
    assert cur_a.fetchall() == [("tenant-b", "b-1")], "pooled connection retained prior tenant"
    a.commit()

    # A committed assertion cannot be replayed in a later transaction.
    a.autocommit = False
    cur_a = a.cursor()
    cur_a.execute("SELECT snarg_identity.verify_assertion(%s,%s)",
                  (Binary(assertion_a), Binary(signature_a)))
    assert cur_a.fetchone()[0] is False, "cross-transaction replay was accepted"
    a.rollback()
    a.close()

    b = connect("snarg_runtime_b")
    cur_b, _, _ = establish(b, signing_key, "tenant-b")
    cur_b.execute("SELECT tenant_id, record_id FROM snarg_identity.tenant_records ORDER BY record_id")
    rows_b = cur_b.fetchall()
    assert rows_b == [("tenant-b", "b-1")], rows_b
    cur_b.execute("SET LOCAL aegis.tenant_id = 'tenant-a'")
    cur_b.execute("SELECT tenant_id, record_id FROM snarg_identity.tenant_records")
    assert cur_b.fetchall() == [("tenant-b", "b-1")], "legacy GUC changed verified tenant"
    b.commit()
    b.close()

    # A verified binding is transaction-scoped and disappears on rollback.
    d = connect("snarg_runtime_a")
    cur_d, _, _ = establish(d, signing_key, "tenant-a")
    cur_d.execute("SELECT count(*) FROM snarg_identity.tenant_records")
    assert cur_d.fetchone()[0] == 1, "verified tenant binding was not active"
    d.rollback()
    cur_d = d.cursor()
    cur_d.execute("SELECT count(*) FROM snarg_identity.tenant_records")
    assert cur_d.fetchone()[0] == 0, "tenant binding survived transaction rollback"
    d.close()

    # Exercise the same protocol through a real PgBouncer transaction pool.
    # The challenge, broker signing step, verification, and protected query all
    # remain inside one explicit transaction so PgBouncer pins one backend.
    pooled = connect("snarg_runtime_a", port=6432)
    pooled.autocommit = False
    pooled_cur = pooled.cursor()
    pooled_cur.execute("SELECT pg_backend_pid()")
    pinned_pid = pooled_cur.fetchone()[0]
    pooled_cur.execute("SELECT * FROM snarg_identity.issue_challenge()")
    pooled_challenge = pooled_cur.fetchone()
    assert pooled_challenge[1] == pinned_pid, "PgBouncer changed backend before challenge issuance"
    pooled_assertion = make_assertion(pooled_cur, pooled_challenge, "tenant-a")
    pooled_signature = signing_key.sign(b"SNARG-PQ/TENANT-ASSERTION/v1\x00" + pooled_assertion).signature
    pooled_cur.execute("SELECT pg_backend_pid()")
    assert pooled_cur.fetchone()[0] == pinned_pid, "PgBouncer changed backend during broker signing"
    pooled_cur.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(pooled_assertion), Binary(pooled_signature)),
    )
    assert pooled_cur.fetchone()[0] is True, "PgBouncer transaction-pool assertion rejected"
    pooled_cur.execute("SELECT pg_backend_pid()")
    assert pooled_cur.fetchone()[0] == pinned_pid, "PgBouncer changed backend during verification"
    pooled_cur.execute("SELECT tenant_id, record_id FROM snarg_identity.tenant_records")
    assert pooled_cur.fetchall() == [("tenant-a", "a-1")], "PgBouncer tenant-A isolation failed"

    # Capture the independent tenant-B episode before provisioning so the
    # postcondition proves its exact identity is preserved, not just its count.
    with psycopg2.connect(**ADMIN) as baseline_conn:
        with baseline_conn.cursor() as baseline_cur:
            baseline_cur.execute(
                """SELECT m.membership_id
                     FROM snarg_control.memberships m
                     JOIN snarg_control.principals p ON p.principal_id=m.principal_id
                    WHERE m.tenant_id='tenant-b' AND p.issuer='ci-broker'
                      AND p.subject='ci-pool-target-tenant-a' AND m.status='active'"""
            )
            baseline_tenant_b_rows = baseline_cur.fetchall()
            assert len(baseline_tenant_b_rows) == 1, (
                "expected exactly one pre-existing tenant-B membership for pooled target"
            )
            baseline_tenant_b_membership_id = baseline_tenant_b_rows[0][0]

    # Exercise the privileged authority bridge through transaction pooling.
    # The target has an independent tenant-B membership; tenant-A provisioning
    # must create only a tenant-A episode and preserve the tenant-B episode.
    pooled_cur.execute("SET LOCAL ROLE snarg_provisioning_runtime")
    pooled_cur.execute(
        "SELECT snarg_control.provision_tenant_membership(%s,%s,%s)",
        ("ci-broker", "ci-pool-target-tenant-a", "pgbouncer_cross_tenant_test"),
    )
    pooled_membership_id = pooled_cur.fetchone()[0]
    pooled_cur.execute("RESET ROLE")
    pooled_cur.execute("SELECT pg_backend_pid()")
    assert pooled_cur.fetchone()[0] == pinned_pid, "PgBouncer changed backend during pooled provisioning"
    pooled.commit()

    with psycopg2.connect(**ADMIN) as verify_conn:
        with verify_conn.cursor() as verify_cur:
            verify_cur.execute(
                """SELECT tenant_id, status, membership_id
                     FROM snarg_control.memberships
                    WHERE principal_id = (
                        SELECT principal_id FROM snarg_control.principals
                         WHERE issuer='ci-broker' AND subject='ci-pool-target-tenant-a'
                    )
                    ORDER BY tenant_id"""
            )
            pooled_memberships = verify_cur.fetchall()
            assert pooled_memberships == [
                ("tenant-a", "active", pooled_membership_id),
                ("tenant-b", "active", baseline_tenant_b_membership_id),
            ], (
                "PgBouncer provisioning changed the tenant-B membership episode: "
                f"{pooled_memberships!r}"
            )

    # After COMMIT, the logical client may receive any backend. Its next
    # transaction must have no inherited tenant binding until a fresh proof.
    pooled_cur = pooled.cursor()
    pooled_cur.execute("SELECT pg_backend_pid()")
    reused_pid = pooled_cur.fetchone()[0]
    assert reused_pid == pinned_pid, (
        "single-backend PgBouncer pool did not reuse the backend across transactions: "
        f"initial={pinned_pid}, next_transaction={reused_pid}"
    )
    pooled_cur.execute("SELECT count(*) FROM snarg_identity.tenant_records")
    assert pooled_cur.fetchone()[0] == 0, "tenant identity leaked across pooled transactions"
    pooled.rollback()

    pooled_cur = pooled.cursor()
    pooled_cur.execute("SELECT * FROM snarg_identity.issue_challenge()")
    pooled_challenge_b = pooled_cur.fetchone()
    pooled_assertion_b = make_assertion(pooled_cur, pooled_challenge_b, "tenant-b")
    pooled_signature_b = signing_key.sign(b"SNARG-PQ/TENANT-ASSERTION/v1\x00" + pooled_assertion_b).signature
    pooled_cur.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(pooled_assertion_b), Binary(pooled_signature_b)),
    )
    assert pooled_cur.fetchone()[0] is True, "PgBouncer pooled tenant switch was rejected"
    pooled_cur.execute("SELECT tenant_id, record_id FROM snarg_identity.tenant_records")
    assert pooled_cur.fetchall() == [("tenant-b", "b-1")], "PgBouncer pooled tenant-B isolation failed"
    pooled.commit()
    pooled.close()

    # Concurrent authorization and membership revocation must serialize; a fresh
    # transaction must deny once the membership's revoked state commits.
    assert_principal_revocation_serialization(signing_key)
    assert_membership_revocation_serialization(signing_key)

    # Race two independent verified sessions through atomic grant lifecycle APIs.
    assert_concurrent_role_grant_lifecycle(signing_key)

    # Competing provisioners must serialize before the destructive permission test.
    assert_concurrent_duplicate_provisioning(signing_key)

    # Run the destructive permission-revocation regression last: it intentionally
    # revokes the fixture's provision permission after proving lock serialization.
    assert_provisioning_revocation_serialization(signing_key)

    # A correctly signed but expired assertion must be rejected.
    expired = connect("snarg_runtime_a")
    expired.autocommit = False
    expired_cur = expired.cursor()
    expired_cur.execute("SELECT * FROM snarg_identity.issue_challenge()")
    expired_challenge = expired_cur.fetchone()
    now = int(time.time())
    expired_assertion = make_assertion(
        expired_cur, expired_challenge, "tenant-a",
        issued_at=now - 120, expires_at=now - 1,
    )
    expired_signature = signing_key.sign(b"SNARG-PQ/TENANT-ASSERTION/v1\x00" + expired_assertion).signature
    expired_cur.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(expired_assertion), Binary(expired_signature)),
    )
    assert expired_cur.fetchone()[0] is False, "expired signed assertion was accepted"
    expired.rollback()
    expired.close()

    # A correctly signed assertion for another audience must be rejected.
    wrong_audience = connect("snarg_runtime_a")
    wrong_audience.autocommit = False
    wrong_cur = wrong_audience.cursor()
    wrong_cur.execute("SELECT * FROM snarg_identity.issue_challenge()")
    wrong_challenge = wrong_cur.fetchone()
    wrong_assertion = make_assertion(
        wrong_cur, wrong_challenge, "tenant-a", audience="another-service"
    )
    wrong_signature = signing_key.sign(b"SNARG-PQ/TENANT-ASSERTION/v1\x00" + wrong_assertion).signature
    wrong_cur.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(wrong_assertion), Binary(wrong_signature)),
    )
    assert wrong_cur.fetchone()[0] is False, "wrong-audience assertion was accepted"
    wrong_audience.rollback()
    wrong_audience.close()


    # Correctly signed assertions with unknown trust metadata, future issuance,
    # invalid actor type, or a nonce not issued by this transaction must fail.
    # Authority contract: a correctly signed assertion may live for at most 60s.
    # Pin both timestamps to one clock sample so the >60s lifetime negative
    # vector cannot become a 60s vector across an integer-second boundary.
    lifetime_test_now = int(time.time())
    assert_signed_rejected(
        signing_key, "tenant-a",
        issued_at=lifetime_test_now,
        expires_at=lifetime_test_now + 61,
    )
    assert_signed_rejected(signing_key, "tenant-a", issuer="untrusted-broker")
    assert_signed_rejected(signing_key, "tenant-a", key_id="unknown-key")
    assert_signed_rejected(
        signing_key, "tenant-a", issued_at=int(time.time()) + 120
    )
    assert_signed_rejected(signing_key, "tenant-a", actor_type="administrator")
    assert_signed_rejected(
        signing_key, "tenant-a", nonce_override="00" * 32
    )

    # Even a valid signature over canonical JSONB that is not an object is invalid.
    malformed = connect("snarg_runtime_a")
    malformed.autocommit = False
    malformed_cur = malformed.cursor()
    malformed_cur.execute("SELECT * FROM snarg_identity.issue_challenge()")
    malformed_cur.fetchone()
    malformed_bytes = b"[]"
    malformed_signature = signing_key.sign(b"SNARG-PQ/TENANT-ASSERTION/v1\x00" + malformed_bytes).signature
    malformed_cur.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(malformed_bytes), Binary(malformed_signature)),
    )
    assert malformed_cur.fetchone()[0] is False, "non-object signed claims were accepted"
    malformed.rollback()
    malformed.close()

    # Signature tampering must fail closed in a fresh transaction.
    c = connect("snarg_runtime_a")
    c.autocommit = False
    cur_c = c.cursor()
    cur_c.execute("SELECT * FROM snarg_identity.issue_challenge()")
    cur_c.fetchone()
    tampered = assertion_a + b" "
    cur_c.execute("SELECT snarg_identity.verify_assertion(%s,%s)",
                  (Binary(tampered), Binary(signature_a)))
    assert cur_c.fetchone()[0] is False, "tampered assertion was accepted"
    c.rollback()
    c.close()

    # Revoking a trusted public key must invalidate otherwise well-formed
    # assertions immediately; runtime principals cannot control this registry.
    revoked = connect("snarg_runtime_a")
    revoked.autocommit = False
    revoked_cur = revoked.cursor()
    revoked_cur.execute("SELECT * FROM snarg_identity.issue_challenge()")
    revoked_challenge = revoked_cur.fetchone()
    revoked_assertion = make_assertion(revoked_cur, revoked_challenge, "tenant-a")
    revoked_signature = signing_key.sign(b"SNARG-PQ/TENANT-ASSERTION/v1\x00" + revoked_assertion).signature
    with psycopg2.connect(**ADMIN) as admin_conn:
        with admin_conn.cursor() as admin_cur:
            admin_cur.execute(
                "UPDATE snarg_identity.trusted_keys SET active = false "
                "WHERE key_id = 'ci-key' AND issuer = 'ci-broker'"
            )
            assert admin_cur.rowcount == 1, "expected exactly one trust anchor to revoke"
    revoked_cur.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(revoked_assertion), Binary(revoked_signature)),
    )
    assert revoked_cur.fetchone()[0] is False, "revoked signing key was accepted"
    revoked.rollback()
    revoked.close()


    print("PASS: direct PostgreSQL and PgBouncer tenant isolation; transaction-bound signed verifier to atomic membership provisioning; unbound and unauthorized provisioning denial; actor-attributed audit; no default roles; protected authority tables; replay/rollback and claim validation")


if __name__ == "__main__":
    main()