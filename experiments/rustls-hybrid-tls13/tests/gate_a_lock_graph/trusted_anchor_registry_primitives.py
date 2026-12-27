#!/usr/bin/env python3
"""Disposable PG16/17 tests for trusted trust-anchor resolver fixture primitives.

Fixture-only: no broker, signature-verifier wrapper, actor authentication,
audit/outbox API, runtime grants, or production identity acceptance.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import sys
from urllib.parse import urlparse

import psycopg2


def validate_dsn(dsn: str) -> str:
    parsed = urlparse(dsn)
    if parsed.scheme not in ("postgres", "postgresql") or not parsed.hostname:
        raise SystemExit("GATE_A_DATABASE_URL must be a PostgreSQL URL with an explicit host")
    addresses = socket.getaddrinfo(parsed.hostname, None)
    if not addresses or not all(ipaddress.ip_address(x[4][0]).is_loopback for x in addresses):
        raise SystemExit("Refusing non-loopback PostgreSQL host")
    dbname = parsed.path.lstrip("/")
    if not dbname.startswith("snarg_gate_a_"):
        raise SystemExit("Disposable database name must start with snarg_gate_a_")
    return dbname


def expect_sqlstate(conn, statement: str, params: tuple, expected: str) -> None:
    try:
        with conn.cursor() as cur:
            cur.execute(statement, params)
        raise AssertionError(f"Expected SQLSTATE {expected}")
    except psycopg2.Error as exc:
        if exc.pgcode != expected:
            raise
        conn.rollback()


def main() -> int:
    dsn = os.environ.get("GATE_A_DATABASE_URL")
    if not dsn:
        raise SystemExit("GATE_A_DATABASE_URL is required")
    dbname = validate_dsn(dsn)
    conn = psycopg2.connect(dsn, connect_timeout=5, application_name="gate-a-trust-anchor-fixture")
    conn.autocommit = False
    tests = []
    try:
        with conn.cursor() as cur:
            cur.execute("SHOW server_version_num")
            version = int(cur.fetchone()[0])
            if not 160000 <= version < 180000:
                raise AssertionError(f"Expected PostgreSQL 16 or 17, got {version}")
            cur.execute("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                        "CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f',p.proowner))) a "
                        "WHERE n.nspname='snarg_control' AND p.proname='resolve_trusted_tenant_assertion_anchor' "
                        "AND a.grantee=0 AND a.privilege_type='EXECUTE'")
            if cur.fetchone()[0]:
                raise AssertionError("Resolver unexpectedly executable by PUBLIC")
            cur.execute("SELECT count(*) FROM pg_constraint WHERE conrelid='snarg_control.trust_anchor_revisions'::regclass "
                        "AND contype='f' AND confrelid <> 'snarg_control.trust_anchor_scopes'::regclass")
            if cur.fetchone()[0]:
                raise AssertionError("Trust-anchor revisions have FK edges outside their own scope registry")
        conn.commit()
        tests.append({"test":"resolver is not PUBLIC and registry has no authority FK edges","result":"PASS"})

        issuer = "https://issuer.example"
        audience = "snarg-pq-postgresql"
        key_id = "fixture-key-1"
        public_key = bytes(range(32))
        with conn.cursor() as cur:
            cur.execute("INSERT INTO snarg_control.trust_anchor_scopes(issuer,key_id,audience) VALUES (%s,%s,%s)",
                        (issuer,key_id,audience))
            cur.execute("""
                INSERT INTO snarg_control.trust_anchor_revisions
                    (issuer,key_id,audience,signature_algorithm,public_key,valid_from,valid_until,
                     created_by_issuer,created_by_subject)
                VALUES (%s,%s,%s,1,%s,clock_timestamp()-interval '1 minute',
                        clock_timestamp()+interval '1 hour','https://bootstrap.example','fixture-operator')
                RETURNING trust_anchor_id,record_version
            """, (issuer,key_id,audience,psycopg2.Binary(public_key)))
            anchor_id, version_id = cur.fetchone()
            cur.execute("SELECT trust_anchor_id,record_version,signature_algorithm,public_key "
                        "FROM snarg_control.resolve_trusted_tenant_assertion_anchor(%s,%s,%s)",
                        (issuer,key_id,audience))
            resolved = cur.fetchone()
            if (resolved[0], resolved[1], resolved[2], bytes(resolved[3])) != (anchor_id,version_id,1,public_key):
                raise AssertionError(f"Resolver returned unexpected registered key: {resolved!r}")
        conn.commit()
        tests.append({"test":"exact issuer/key-id/audience resolves DB-registered key and immutable version",
                      "result":"PASS","trust_anchor_id":anchor_id,"record_version":version_id})

        expect_sqlstate(conn,
            "SELECT * FROM snarg_control.resolve_trusted_tenant_assertion_anchor(%s,%s,%s)",
            (issuer,key_id,"wrong-audience"), "P0002")
        tests.append({"test":"wrong audience fails closed","result":"PASS"})

        expect_sqlstate(conn,
            "UPDATE snarg_control.trust_anchor_revisions SET public_key=%s WHERE trust_anchor_id=%s",
            (psycopg2.Binary(bytes(reversed(range(32)))),anchor_id), "55000")
        tests.append({"test":"registered key bytes are immutable","result":"PASS"})

        expect_sqlstate(conn,
            "INSERT INTO snarg_control.trust_anchor_revisions "
            "(issuer,key_id,audience,signature_algorithm,public_key,valid_from,valid_until,created_by_issuer,created_by_subject) "
            "VALUES (%s,%s,%s,1,%s,clock_timestamp(),clock_timestamp()+interval '1 hour','https://bootstrap.example','fixture-operator')",
            (issuer,key_id,audience,psycopg2.Binary(bytes([9]*32))), "23P01")
        tests.append({"test":"overlapping active validity for exact scope rejected","result":"PASS"})

        # Approved overlap is represented by distinct key IDs, never by
        # ambiguous active revisions sharing one signed key_id.
        overlap_key_id = "fixture-key-2"
        with conn.cursor() as cur:
            cur.execute("INSERT INTO snarg_control.trust_anchor_scopes(issuer,key_id,audience) VALUES (%s,%s,%s)",
                        (issuer,overlap_key_id,audience))
            cur.execute("""
                INSERT INTO snarg_control.trust_anchor_revisions
                    (issuer,key_id,audience,signature_algorithm,public_key,valid_from,valid_until,
                     created_by_issuer,created_by_subject)
                VALUES (%s,%s,%s,1,%s,clock_timestamp()-interval '1 minute',
                        clock_timestamp()+interval '1 hour','https://bootstrap.example','fixture-operator')
            """, (issuer,overlap_key_id,audience,psycopg2.Binary(bytes([7]*32))))
        conn.commit()
        tests.append({"test":"old/new rotation overlap supported with distinct key IDs","result":"PASS"})

        with conn.cursor() as cur:
            cur.execute("""
                UPDATE snarg_control.trust_anchor_revisions
                   SET lifecycle_state='revoked', lifecycle_changed_at=clock_timestamp(),
                       lifecycle_changed_by_issuer='https://bootstrap.example',
                       lifecycle_changed_by_subject='fixture-operator',
                       lifecycle_reason_code='fixture_revocation'
                 WHERE trust_anchor_id=%s
            """, (anchor_id,))
        conn.commit()
        expect_sqlstate(conn,
            "SELECT * FROM snarg_control.resolve_trusted_tenant_assertion_anchor(%s,%s,%s)",
            (issuer,key_id,audience), "P0002")
        tests.append({"test":"revoked revision no longer resolves","result":"PASS"})

        print(json.dumps({
            "schema":"snarg-pq.gate-a.trusted-anchor-registry-primitives.v1",
            "database":dbname,
            "postgres_server_version_num":version,
            "tests":tests,
            "fixture_only":True,
            "trusted_signature_verification":False,
            "production_api_tested":False,
            "gate_a_acceptance":False
        },sort_keys=True))
        return 0
    finally:
        conn.rollback()
        conn.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(json.dumps({"status":"FAIL","error":repr(exc),"fixture_only":True,
                          "gate_a_acceptance":False}),file=sys.stderr)
        raise
