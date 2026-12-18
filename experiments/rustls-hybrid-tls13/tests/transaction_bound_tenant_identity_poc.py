#!/usr/bin/env python3
"""Disposable PostgreSQL 16 end-to-end smoke for transaction-bound tenant identity."""
import os
import time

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
            cur.execute(
                """INSERT INTO snarg_identity.trusted_keys(key_id, issuer, public_key)
                   VALUES ('ci-key', 'ci-broker', %s)""",
                (Binary(bytes(signing_key.verify_key)),),
            )
            cur.execute(
                """INSERT INTO snarg_identity.tenant_records(tenant_id, record_id, payload)
                   VALUES ('tenant-a','a-1','A secret'), ('tenant-b','b-1','B secret')"""
            )


def make_assertion(cur, challenge, tenant, *, issued_at=None, expires_at=None,
                   audience="snarg-pq-postgresql", issuer="ci-broker",
                   key_id="ci-key", actor_type="human", nonce_override=None):
    nonce, pid, xid = challenge
    nonce = nonce if nonce_override is None else nonce_override
    now = int(time.time())
    issued_at = now if issued_at is None else issued_at
    expires_at = now + 60 if expires_at is None else expires_at
    # Let PostgreSQL serialize JSONB; the broker signs these exact canonical bytes.
    cur.execute(
        """SELECT jsonb_build_object(
             'version','1','audience',%s,
             'tenant_id',%s,'subject_id',%s,'actor_type',%s,
             'issuer',%s,'key_id',%s,
             'issued_at',%s,'expires_at',%s,'backend_pid',%s,
             'transaction_id',%s,'nonce',%s
           )::text""",
        (audience, tenant, f"ci-user-{tenant}", actor_type, issuer, key_id,
         str(issued_at), str(expires_at), str(pid), str(xid), nonce),
    )
    return cur.fetchone()[0].encode("utf-8")


def establish(conn, signing_key, tenant):
    conn.autocommit = False
    cur = conn.cursor()
    cur.execute("SELECT * FROM snarg_identity.issue_challenge()")
    challenge = cur.fetchone()
    assertion = make_assertion(cur, challenge, tenant)
    signature = signing_key.sign(assertion).signature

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



def assert_signed_rejected(signing_key, tenant, **claim_overrides):
    """A correctly signed but policy-invalid assertion must fail closed."""
    conn = connect("snarg_runtime_a")
    conn.autocommit = False
    cur = conn.cursor()
    cur.execute("SELECT * FROM snarg_identity.issue_challenge()")
    challenge = cur.fetchone()
    assertion = make_assertion(cur, challenge, tenant, **claim_overrides)
    signature = signing_key.sign(assertion).signature
    cur.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(assertion), Binary(signature)),
    )
    accepted = cur.fetchone()[0]
    conn.rollback()
    conn.close()
    assert accepted is False, f"invalid signed claims were accepted: {claim_overrides}"


def main():
    signing_key = SigningKey.generate()
    provision(signing_key)

    # Distinct database LOGIN principals, not SET ROLE or a caller-controlled GUC.
    a = connect("snarg_runtime_a")
    cur_a, assertion_a, signature_a = establish(a, signing_key, "tenant-a")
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
    signature_b = signing_key.sign(assertion_b).signature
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
    pooled_signature = signing_key.sign(pooled_assertion).signature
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
    pooled.commit()

    # After COMMIT, the logical client may receive any backend. Its next
    # transaction must have no inherited tenant binding until a fresh proof.
    pooled_cur = pooled.cursor()
    pooled_cur.execute("SELECT count(*) FROM snarg_identity.tenant_records")
    assert pooled_cur.fetchone()[0] == 0, "tenant identity leaked across pooled transactions"
    pooled.rollback()

    pooled_cur = pooled.cursor()
    pooled_cur.execute("SELECT * FROM snarg_identity.issue_challenge()")
    pooled_challenge_b = pooled_cur.fetchone()
    pooled_assertion_b = make_assertion(pooled_cur, pooled_challenge_b, "tenant-b")
    pooled_signature_b = signing_key.sign(pooled_assertion_b).signature
    pooled_cur.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(pooled_assertion_b), Binary(pooled_signature_b)),
    )
    assert pooled_cur.fetchone()[0] is True, "PgBouncer pooled tenant switch was rejected"
    pooled_cur.execute("SELECT tenant_id, record_id FROM snarg_identity.tenant_records")
    assert pooled_cur.fetchall() == [("tenant-b", "b-1")], "PgBouncer pooled tenant-B isolation failed"
    pooled.commit()
    pooled.close()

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
    expired_signature = signing_key.sign(expired_assertion).signature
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
    wrong_signature = signing_key.sign(wrong_assertion).signature
    wrong_cur.execute(
        "SELECT snarg_identity.verify_assertion(%s,%s)",
        (Binary(wrong_assertion), Binary(wrong_signature)),
    )
    assert wrong_cur.fetchone()[0] is False, "wrong-audience assertion was accepted"
    wrong_audience.rollback()
    wrong_audience.close()


    # Correctly signed assertions with unknown trust metadata, future issuance,
    # invalid actor type, or a nonce not issued by this transaction must fail.
    # Authority contract: a correctly signed assertion may live for at most 60s.\n    assert_signed_rejected(\n        signing_key, "tenant-a", expires_at=int(time.time()) + 61\n    )\n    assert_signed_rejected(signing_key, "tenant-a", issuer="untrusted-broker")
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
    malformed_signature = signing_key.sign(malformed_bytes).signature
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
    revoked_signature = signing_key.sign(revoked_assertion).signature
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


    print("PASS: direct PostgreSQL and PgBouncer transaction-pool tenant isolation, backend pinning, cross-transaction identity cleanup, protected authority tables, privilege escalation denial, legacy-GUC resistance, replay/rollback rejection, issuer/key/expiry/audience/actor/nonce validation, malformed-claim and signature rejection")


if __name__ == "__main__":
    main()
