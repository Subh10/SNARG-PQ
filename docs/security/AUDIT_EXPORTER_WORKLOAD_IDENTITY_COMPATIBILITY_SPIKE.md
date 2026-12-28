# Audit Exporter Workload-Identity Compatibility Spike

**Status:** compatibility gate passed in disposable PostgreSQL 16 CI on 2026-12-29; candidate self-hosted profile validated, not production-approved.
**Scope:** prove a dedicated audit-exporter workload can authenticate to PostgreSQL using short-lived OpenBao-issued client certificates, without shared passwords or role inheritance.
**Related contract:** `docs/security/AUTHORITY_AUDIT_INTEGRITY_RETENTION_CONTRACT.md`, sections 7–8.
**Current candidate boundary:** migration 0009 adds ordered streams and lease-fenced claim/acknowledgement functions. No exporter LOGIN, production EXECUTE grants, archive, or production deployment is created.

## Decision

The disposable PostgreSQL 16 compatibility spike has passed, including after the OpenBao image was pinned by immutable digest. This permits a separately reviewed exporter-protocol implementation to proceed. It does not approve production database roles, grants, credentials, or deployment; those remain gated on the complete restricted-role acceptance and deployment-profile review. The OpenBao PKI + PostgreSQL TLS client-certificate profile remains a candidate reference profile, not a production-approved configuration.

The exporter must be a distinct workload identity. A database role name, caller-supplied worker ID, session variable, request header, or freely assumable role is not authentication.

## Test environment

Use disposable PostgreSQL 16 and OpenBao instances in CI or an isolated test environment. The current harness pins the OpenBao image by immutable digest. Do not use production credentials, customer data, or the production database.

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

## Work deferred pending separate implementation and security review

- Dedicated exporter LOGIN role and production grants.
- Exporter-only claim, acknowledge, retry, and lease functions.
- Lease-token and generation fencing.
- Durable checkpoint advancement after independent archive confirmation.
- Ordered per-tenant export sequence and replay protocol.
- External archive adapter, signed checkpoint creation, key rotation, and retention operations.

Migration 0009 implements the database-side ordered stream, bounded claim, lease fencing, and contiguous acknowledgement API, with no production grants. These controls are still candidate-only and do not establish independently persisted archive evidence. The current outbox remains transactionally populated and is not yet an independently exported archive.

## Exporter implementation gate

Complete the production exporter service and independent archive as a separate reviewed slice. The database migration now provides the following candidate semantics:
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

**Compatibility gate: PASSED (disposable CI only).** The digest-pinned harness commit `c33ad2ab3b2e5e624619e1dfe8b6b4cbac2cfba2` passed all 9 associated pull-request workflows, including `Audit exporter workload identity compatibility` (run `52359981575`) and `PostgreSQL 16 pgsodium verifier runtime smoke` (run `52359981435`). The harness exercised PostgreSQL 16.16 and OpenBao 2.7.4, including valid client-certificate mapping, missing/expired/wrong-identity/untrusted-certificate rejection, CRL revocation after PostgreSQL reload, certificate renewal, and CA overlap/cutover. The OpenBao image is pinned to `sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908`.

This pass validates the candidate OpenBao PKI + PostgreSQL TLS client-certificate compatibility path in disposable CI only. It does not measure a production revocation propagation SLO, approve a deployment profile, create production credentials/roles/grants, implement claim/acknowledgement functions, configure an archive, or authorize deployment. Exporter protocol implementation remains a separate reviewed migration/service slice. No production migration or deployment has occurred.


## Candidate database protocol implementation status

Migration `services/snarg-pq-migrator/migrations/0009_audit_outbox_exporter_claim_ack_api.sql` now supplies per-tenant stream sequencing, a separate system stream, versioned payload metadata, bounded contiguous claims, random lease tokens, monotonic lease generations, authenticated `session_user` checks, and exact contiguous acknowledgements. A dedicated NOLOGIN function-owner role has column-scoped outbox/checkpoint privileges; the migration issues no exporter-login or PUBLIC EXECUTE grant.

The disposable PostgreSQL integration test covers ordered claims, a competing session, exact acknowledgement, lease expiry/reclaim, stale-generation rejection, and direct-table denial. This is a candidate database protocol, not proof of a production exporter deployment or archive. The acknowledgement API necessarily trusts the authenticated exporter to call it only after independent archive confirmation; it cannot verify an external write itself.
