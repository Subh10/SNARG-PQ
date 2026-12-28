# Audit Exporter Workload-Identity Compatibility Spike

**Status:** required pre-implementation gate; not an approved deployment profile.
**Scope:** prove a dedicated audit-exporter workload can authenticate to PostgreSQL using short-lived OpenBao-issued client certificates, without shared passwords or role inheritance.
**Related contract:** `docs/security/AUTHORITY_AUDIT_INTEGRITY_RETENTION_CONTRACT.md`, sections 7–8.
**Current production boundary:** migrations 0005–0008 create transactional authority audit/outbox evidence, but no exporter login, claim/acknowledgement API, or runtime grants.

## Decision

Do not add production exporter database roles, grants, SECURITY DEFINER claim/acknowledgement functions, or lease state until this compatibility spike passes on the supported PostgreSQL 16 deployment profile. The OpenBao PKI + PostgreSQL TLS client-certificate profile remains a candidate only.

The exporter must be a distinct workload identity. A database role name, caller-supplied worker ID, session variable, request header, or freely assumable role is not authentication.

## Test environment

Use disposable PostgreSQL 16 and OpenBao instances in CI or an isolated test environment. Pin exact image versions by immutable digest before treating results as reproducible. Do not use production credentials, customer data, or the production database.

The harness must provision:
- a dedicated NOLOGIN function-owner role;
- one dedicated exporter LOGIN role with no role memberships and no direct table privileges;
- separate broker, provisioning, and ordinary-worker roles for negative tests;
- a test CA and short-lived client certificates issued by OpenBao PKI;
- a disposable authority schema and synthetic audit/outbox rows.

The test must not create a superuser exporter or grant the exporter membership in the schema owner, migration, broker, provisioning, or application roles.

## Required acceptance matrix

| Case | Expected result |
|---|---|
| Valid OpenBao-issued exporter certificate | TLS and PostgreSQL authentication succeed as the dedicated exporter login |
| Missing client certificate | Connection rejected |
| Expired certificate | Connection rejected |
| Certificate signed by an untrusted CA | Connection rejected |
| Certificate mapped to another identity | Connection rejected or maps only to a distinct, non-privileged login |
| Revoked certificate | Rejected within a measured and documented revocation-propagation window |
| Valid certificate renewal during CA overlap | New certificate succeeds; old certificate follows its configured overlap/expiry policy |
| Broker/provisioner/ordinary worker attempts exporter function | Execute denied |
| Exporter attempts direct SELECT/INSERT/UPDATE/DELETE/TRUNCATE on source audit, authority, or outbox tables | Denied |
| Exporter attempts SET ROLE / membership escalation | Denied |
| Exporter attempts schema creation, ownership change, role creation, replication, or RLS bypass | Denied |
| Exporter attempts function calls with invalid identity, stale lease, wrong token, or out-of-batch event IDs | Denied |

Capture effective privileges and role-membership edges from the authenticated exporter session. Do not accept GRANT-script inspection as a substitute for live ACL assertions.

## Required evidence

1. Exact PostgreSQL and OpenBao versions and image digests.
2. OpenBao PKI role, certificate subject/SAN mapping, TTL, renewal, CA chain, and revocation configuration.
3. PostgreSQL TLS and certificate-authentication configuration used by the test.
4. Logs proving valid and negative authentication cases.
5. Measured certificate revocation propagation window and the mechanism that enforces it (CRL, CA rotation/reload, or another supported mechanism).
6. Live SQL evidence for effective role attributes, memberships, schema privileges, table privileges, and function EXECUTE privileges.
7. Renewal and CA-overlap test evidence.
8. Reproducible CI invocation and retained logs.

## Fail-closed decision

The candidate profile passes only if all required positive and negative cases pass, the revocation window is explicit and acceptable, and the authenticated exporter has no direct source-table access or privilege-escalation path.

If PostgreSQL cannot enforce the required certificate revocation or identity mapping behavior, reject this profile. Evaluate another workload-identity adapter before implementing exporter SQL. Do not weaken the contract by substituting a shared static password.

## Work explicitly deferred until this gate passes

- Dedicated exporter LOGIN role and production grants.
- Exporter-only claim, acknowledge, retry, and lease functions.
- Lease-token and generation fencing.
- Durable checkpoint advancement after independent archive confirmation.
- Ordered per-tenant export sequence and replay protocol.
- External archive adapter, signed checkpoint creation, key rotation, and retention operations.

These are not marked implemented by this spike. The current outbox remains transactionally populated and is not yet an independently exported archive.

## Next implementation gate after a pass

Implement the production exporter protocol as a separate reviewed migration and service slice. Required semantics:
- per-tenant monotonic sequence allocated under a transactionally locked stream-head row (not inferred from identity values or timestamps);
- stable event UUIDs and deterministic, versioned event encoding;
- at-least-once delivery with idempotent archive writes;
- claim leases fenced by authenticated exporter identity, random token, and monotonically increasing generation;
- acknowledge only the exact claimed batch after archive confirmation;
- checkpoint advancement only after confirmed delivery; never skip a failed event;
- expired-lease reclaim and crash-after-archive safe redelivery;
- strict exporter-only database access, with no source audit mutation rights;
- tests for concurrency, ordering, duplicate replay, archive outage, rollback, checkpoint recovery, and privilege denial.

Database-local hash chaining may provide row-level tamper evidence, but it is not protection against a database owner or superuser rewriting the entire chain. Independent signed checkpoints and immutable archive storage remain separate required controls.

## Current status

**Not run / not passed.** This document defines the acceptance gate. No exporter credentials, roles, grants, production migration, deployment, or archive configuration have been created.
