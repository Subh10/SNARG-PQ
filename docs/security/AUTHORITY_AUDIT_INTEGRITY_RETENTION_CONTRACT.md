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
