# SNARG-PQ Authority Audit Integrity and Retention Contract

**Status:** F-04 design contract; implementation and operational validation remain open.  
**Scope:** `snarg_control.authority_audit` and `snarg_control.authorization_decisions` in the isolated PostgreSQL tenant-authority prototype.  
**Decision:** database append-only triggers are necessary but insufficient. Do not treat this database table as independently tamper-proof and do not claim production audit compliance until the external archive, key custody, retention, and restore gates below are implemented and exercised.

## 1. Threat boundary

The current prototype rejects ordinary UPDATE, DELETE, and TRUNCATE operations on audit rows. This protects against accidental mutation and ordinary runtime DML when grants are correctly scoped. It does **not** protect against a database superuser, table owner, compromised migration credential, rewritten backup, malicious restore operator, or an attacker who can alter both the rows and any integrity metadata stored only in the same database.

The security claim must therefore be limited to: *runtime append-only enforcement inside the database privilege boundary*. External tamper evidence is a separate control.

## 2. Required event envelope

Every security-relevant authority mutation must write its audit event in the same PostgreSQL transaction as the state change. The transaction must fail closed if the mandatory audit insert or durable outbox insert fails.

The canonical event envelope should include:
- stable event UUID and schema/version identifier;
- tenant identifier (or an explicitly scoped system-event marker);
- actor issuer, subject, and actor class derived from the verified transaction-bound identity, never caller-asserted fields;
- event type, target type, target identifier, decision, and stable reason code;
- UTC occurrence timestamp, transaction identifier, request/correlation identifier, and idempotency key where applicable;
- minimal structured details with an explicit allowlist and redaction policy;
- previous-event digest and current-event digest, computed over a deterministic canonical encoding.

Do not put access tokens, private keys, credentials, raw secrets, or unnecessary personal data in audit details. Define field-level retention and deletion/anonymization policy before storing additional identity attributes.

## 3. Integrity construction

Use a per-stream hash chain (at minimum per tenant; system events use a separate stream). Canonicalization must be versioned and deterministic. Each event digest covers the canonical event envelope, previous digest, and stream identifier. Concurrent writers must serialize digest allocation per stream using a narrowly scoped transactional head row or equivalent mechanism; never calculate the chain head outside the committing transaction.

A chain stored only in PostgreSQL is tamper-evident against row-level edits only while its database trust boundary holds. It is not independent protection against privileged database compromise.

Periodically produce signed checkpoints containing stream identifier, highest committed event sequence, event timestamp range, chain head digest, canonicalization version, and checkpoint creation time. Sign checkpoints with a key held outside the database in a dedicated KMS/HSM or equivalent signing service. The database must not possess the checkpoint private key. Record key identifiers and rotation metadata, never key material.

## 4. Independent archive and delivery

Insert an outbox record in the same transaction as each mandatory audit event. A separate exporter reads committed outbox entries, verifies sequence continuity and event digests, and writes immutable batches plus signed checkpoints to independently administered storage.

The archive target must support retention lock / WORM semantics, separate administrative credentials, encryption at rest, access logging, and retention policies that database administrators cannot shorten. Choose the concrete provider only after deployment-region, sovereign-residency, legal-hold, and customer retention requirements are known.

Exporter behavior:
- at-least-once delivery with deterministic event IDs and idempotent archive writes;
- durable cursor/checkpoint persisted only after archive confirmation;
- bounded retries with alerting and no silent skip;
- gap, duplicate, digest, signature, and checkpoint verification;
- backpressure and capacity alarms before outbox growth threatens database availability;
- a documented recovery path that resumes from the last independently verified checkpoint.

The exporter must not have UPDATE/DELETE authority over source audit rows or tenant authority tables. Archive administration must be separated from database administration.

## 5. Retention, privacy, and access

Define retention by event class and jurisdiction before production rollout. Support legal hold and customer-specific policy without allowing an ordinary tenant administrator or database operator to silently shorten immutable retention. Restrict archive reads by tenant and operational purpose; log and review archive access. Encrypt transport and archive objects. Define deletion/anonymization for personal data in a way that preserves the integrity proof (for example, avoid collecting unnecessary personal data or use separately governed encrypted attributes); do not silently rewrite immutable event payloads.

## 6. Required adversarial and operational tests

F-04 cannot close on SQL trigger tests alone. Required evidence:

1. **Runtime denial:** broker, provisioning, and ordinary application roles cannot UPDATE, DELETE, TRUNCATE, disable triggers, change ownership, or access exporter credentials.
2. **Atomicity:** inject audit/outbox insert failures during grant, revoke, delegation, membership provisioning, and policy changes; assert the protected state change rolls back completely.
3. **Tamper detection:** in a disposable privileged test environment, alter/delete/reorder an archived or database event and prove independent verification detects the first broken sequence/digest/checkpoint.
4. **Archive outage:** make archive storage unavailable; prove outbox remains durable, retries are bounded, alerts fire, and no event is silently marked delivered.
5. **Duplicate/replay:** redeliver batches and checkpoints; verify idempotent archive behavior and no event loss or double-counted sequence.
6. **Key rotation:** verify checkpoint signature validation across active and retired signing-key identifiers, with documented compromise/revocation handling.
7. **Backup/restore:** restore database and outbox from backup, reconcile against the independent archive checkpoint, detect rollback/truncation, and resume export without gaps.
8. **Retention/hold:** exercise expiry, legal hold, access review, and policy-change authorization in a production-like environment.
9. **Disaster recovery:** document RPO/RTO, restore ordering, operator separation, evidence capture, and a witnessed recovery drill.

## 7. Closure criteria

F-04 may be marked closed only when all of the following are true:
- canonical event envelope and privacy/retention policy are approved;
- same-transaction audit plus outbox behavior is implemented and tested for every mandatory mutation;
- independently administered immutable archive is configured in the intended deployment region;
- external signing-key custody, checkpoint generation, verification, and rotation are tested;
- adversarial tamper, outage, replay, backup/restore, retention, and recovery tests pass with retained evidence;
- operational ownership, alerting, access review, legal hold, RPO/RTO, and incident procedures are documented;
- independent security review accepts the design and implementation.

**Current conclusion:** the prototype has append-only triggers and runtime privilege restrictions, but it has no demonstrated independent archive, external checkpoint signing, retention operations, or restore reconciliation. F-04 remains open. This document is a design gate, not evidence of implemented controls or production readiness.

## 7. Exporter identity and database access contract

The outbox is not an application API. Do not grant direct table access to the broker, provisioning runtime, tenant application roles, or a general-purpose worker role.

Before enabling export, the deployment must provide a dedicated exporter service identity with all of these properties:

- Authentication is established by the deployment's approved workload-identity or mutually authenticated transport mechanism. A caller-supplied tenant ID, request header, PostgreSQL session variable, or freely assumable database role is not proof of exporter identity.
- The PostgreSQL login is dedicated to the exporter and is not shared with application services, migrations, operators, or other workers. Its authentication material is provisioned and rotated outside the database; no credential is stored in the outbox.
- The login has no superuser, role-creation, database-creation, replication, RLS-bypass, or ownership capability. It is not a member of broker, provisioning, tenant application, or schema-owner roles.
- The login receives no direct SELECT/INSERT/UPDATE/DELETE/TRUNCATE rights on audit rows, tenant-authority tables, or the outbox. It invokes only narrowly scoped, fixed-search-path database functions owned by a dedicated NOLOGIN function-owner role.
- Claim returns a bounded batch with stable event IDs and a lease token. Concurrent exporters cannot own the same live lease; expired leases can be reclaimed without deleting or mutating the source audit event.
- Acknowledge is accepted only for the matching exporter identity, lease token, and claimed event IDs, and only after the exporter has independently confirmed immutable archive persistence. Failed attempts record bounded, redacted error codes and retry state; they cannot mark an event delivered.
- The exporter cannot rewrite event payloads, source audit rows, tenant state, signing-key metadata, or retention policy. It cannot shorten leases or bypass retry limits.
- Export operations are idempotent. A crash after archive write but before acknowledgement causes safe redelivery, not event loss. Cursor advancement follows archive confirmation and is independently verifiable.
- Database and archive administration remain separate. Exporter authentication, lease activity, acknowledgement, failures, and backlog are observable and alertable.

Do not implement the database login or choose a specific authentication adapter until the first supported deployment profile has selected and tested its workload-identity mechanism. Do not use a shared static password as a substitute for that decision.

### Exporter-boundary acceptance tests

1. Broker, provisioning, application, and ordinary worker roles cannot execute exporter functions or assume the exporter identity.
2. The exporter cannot read or mutate source audit rows, tenant authority tables, signing-key records, or retention policy.
3. Unauthenticated, wrong-identity, expired-lease, mismatched-token, and out-of-batch acknowledgements fail closed.
4. Two independent exporters racing for a batch receive disjoint leases; lease expiry permits safe reclaim.
5. Archive success followed by process crash produces safe idempotent redelivery; archive failure never advances the durable cursor or marks events delivered.
6. Replayed acknowledgements, duplicate archive responses, bounded retry exhaustion, and exporter credential rotation are covered.
7. A live database ACL attestation proves the effective privileges and role-membership graph, not merely the intended GRANT statements.

This section remains the design and deployment contract. Candidate claim/acknowledgement functions and lease state are now present in migration 0009 and covered by disposable PostgreSQL acceptance tests; this does not prove production authentication, independent archive persistence, signing, retention, or recovery. F-04 remains open until the chosen deployment adapter, immutable archive, signing, retention, and recovery evidence pass review.


## 8. Self-hosted reference authentication profile (candidate; compatibility validated in CI only)

The first self-hosted reference profile to validate is:

- OpenBao PKI issues a short-lived client certificate to the dedicated audit-exporter workload.
- PostgreSQL TLS requires and verifies client certificates against a deployment-managed CA trust bundle.
- PostgreSQL certificate authentication maps the certificate identity to one dedicated, non-inheriting exporter login; the login has no direct table privileges and can invoke only the constrained claim/acknowledgement functions.
- Private keys are generated and held by the workload's protected key store where supported; they are not placed in the database, source repository, container image, or outbox.
- Certificate issuance, renewal, expiry, revocation distribution, trust-bundle rotation, and emergency disablement are owned by the deployment identity operator, separately from database and archive operators.

This candidate profile passed the disposable PostgreSQL 16 CI compatibility spike on digest-pinned commit `c33ad2ab3b2e5e624619e1dfe8b6b4cbac2cfba2` (workflow run `52359981575`), including certificate mapping, negative identity/CA cases, expiry, CRL revocation after PostgreSQL reload, renewal, and CA overlap/cutover. All 9 workflows associated with that pull-request commit passed. The test used PostgreSQL 16.16 and OpenBao 2.7.4; the OpenBao image is pinned to digest `sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908`.

This is compatibility evidence for a disposable CI profile, not production approval. It does not establish a production revocation-propagation SLO, production key custody, deployment-region trust configuration, or an operational runbook. Do not deploy it or issue production credentials based solely on this document.

### Compatibility spike evidence (passed; production approval remains separate)

1. Pin the supported OpenBao and PostgreSQL versions and document the exact PKI issuance, certificate subject/SAN, TTL, renewal, and CA-chain configuration.
2. In the PostgreSQL 16 CI environment, configure TLS client-certificate verification and certificate authentication; prove a valid exporter certificate maps only to the intended login.
3. Prove missing, expired, wrong-CA, wrong-identity, and revoked certificates are rejected. Verify how revocation reaches PostgreSQL (CRL/CA rotation/reload) and measure the maximum revocation propagation window.
4. Prove certificate renewal and CA overlap/rotation work without granting a second identity or interrupting valid in-flight export.
5. Inspect the effective role graph and privileges from the authenticated exporter session; prove no role escalation, table access, or access to other tenant/security data.
6. Capture reproducible CI logs and a deployment runbook. If the revocation or identity-mapping requirements cannot be met, reject this profile and evaluate another workload-identity adapter before provisioning production exporter credentials or granting the candidate API.

The disposable compatibility spike has passed, so a separately reviewed exporter protocol implementation may proceed. Production login/function grants and deployment still require complete restricted-role adversarial acceptance, a measured revocation-propagation objective, deployment-specific key custody and trust configuration, and explicit deployment approval.


## 9. Candidate database protocol implementation (migration 0009)

Candidate migration `0009_audit_outbox_exporter_claim_ack_api.sql` implements the database-side ordered delivery boundary:

- Existing outbox rows are assigned per-tenant sequences in stable event-ID order; system events use a separate stream. Migration fails closed if legacy rows are already marked exported.
- New outbox rows allocate their stream sequence while holding the stream-head row lock in the same transaction as the source audit insert.
- Event payloads carry encoding version 1. The stable event UUID and ordered stream sequence are returned to the exporter; canonical hashing and signed checkpoint generation remain external responsibilities.
- Claim is bounded to 1–100 events and one stream. It will not leapfrog a live lease, skip a sequence, or claim a batch with an exported row beyond the checkpoint.
- Each claim uses a random token, a monotonically increasing per-event lease generation, expiry, and the PostgreSQL `session_user` identity. Expired leases can be reclaimed; old tokens and generations are fenced.
- Acknowledgement requires the exact ordered event IDs, matching lease generations and token, the same authenticated exporter identity, and an unexpired lease. It advances the database stream cursor only over a contiguous batch.
- The dedicated `snarg_audit_exporter_fn_owner` role receives SELECT and column-scoped UPDATE only on outbox/stream state. It has no source-audit table privileges. The migration does not grant PUBLIC or exporter-login EXECUTE and does not create a LOGIN identity.

The disposable PostgreSQL integration test grants the two functions to a test-only exporter login and verifies direct-table denial, bounded ordered claims, competing exporter denial while a lease is live, acknowledgement, expired-lease reclaim, generation/token fencing, and absence of direct outbox SELECT/UPDATE rights. The test does not prove a production mTLS deployment or archive write.

**Important boundary:** the acknowledgement function cannot independently inspect an external archive. It trusts that the authenticated exporter calls it only after confirming immutable archive persistence. A compromised exporter identity could lie. Independent archive verification, signed external checkpoints, alerting, and restore reconciliation remain mandatory. The database `last_exported_sequence` is not itself an independently trusted checkpoint. F-04 remains open.
