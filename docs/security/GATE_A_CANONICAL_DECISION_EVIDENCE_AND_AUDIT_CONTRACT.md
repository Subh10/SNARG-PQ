# Gate A Canonical Decision Evidence and Audit Contract — Proposal

Status: proposed schema/API contract for review. This document does not authorize production DDL, runtime grants, deployment, release, or merge.

## 1. Scope and current incompatibility

The canonical migration at this revision defines:

- `snarg_control.authorization_decisions` with a generated `decision_id`, tenant/principal/membership attribution, actor type, resource/action, allow/deny result, reason, authorization epoch, catalogue version, and `correlation_id`.
- `snarg_control.authority_audit` as append-only evidence with actor, event/target, decision, reason, correlation, and JSON details.
- `snarg_control.authority_audit_outbox`, populated atomically by an AFTER INSERT trigger on the audit table.

It does not define a `transaction_id` column or the immutable verifier evidence required by the Gate A decision record. The experimental bridge's insert of `transaction_id` is therefore incompatible and is not a production specification.

## 2. Proposed canonical decision evidence

Keep `decision_id` as the durable application-level decision identifier. Add the following evidence to the canonical decision record in a separately reviewed additive migration:

- `top_level_xid xid8 NOT NULL`: PostgreSQL top-level transaction identity captured inside the protected transaction using `pg_current_xact_id()`. This is evidence of the transaction that committed the decision, not an authorization credential.
- `assertion_version` and `assertion_algorithm`: exact protocol version and algorithm identifier.
- `trust_anchor_issuer`, `trust_anchor_key_id`, `trust_anchor_audience`, and `trust_anchor_record_version`: immutable trust-anchor identity/version used by the verifier.
- `assertion_digest bytea`: cryptographic digest of the exact canonical signed assertion bytes. Do not store private key material. Whether full signed bytes are retained is a separate privacy, retention, and incident-response decision.
- Preserve `correlation_id`, `authorization_epoch`, and `catalogue_version` as distinct fields. Do not overload correlation ID as a transaction identifier or rename the v1 wire `membership_version` field in storage.

The exact digest algorithm, key-record version type, nullability for system-generated decisions, and migration/backfill behavior must be finalized before DDL. Existing rows cannot truthfully be backfilled with verifier evidence that was never recorded; historical rows must be explicitly marked as legacy/unverified rather than populated with fabricated values.

## 3. Atomic write contract

A protected authorization operation must execute on one pinned PostgreSQL backend in one explicit top-level transaction:

1. Verify the signed assertion against the protected trust-anchor record and retain the revocation-conflicting lock through transaction end.
2. Consume the challenge and establish the backend/xid-bound verified binding.
3. Acquire the complete canonical authority lock set in the approved order.
4. Independently evaluate current tenant, principal, membership, role, permission, epoch, catalogue, and exact scope state.
5. Insert one immutable `authorization_decisions` row containing the result and verifier evidence.
6. Insert the corresponding `authority_audit` row with the same `correlation_id`, actor attribution, decision ID, and evidence summary in `details`.
7. Let the existing audit outbox trigger enqueue the same event in that transaction.
8. Perform the protected database operation and commit.

Any failure in verification, authorization, protected work, decision insert, audit insert, or outbox enqueue must roll back the challenge consumption, binding, decision, audit, outbox, and protected data mutation together. A denial that is itself an auditable decision may commit only its denial evidence and must not execute protected work; the exact denial/rollback API semantics need a separate decision.

The audit row should identify the decision via `target_type='authorization_decision'` and `target_id` equal to the decision ID. A direct FK from audit to decision is not proposed in this note because the existing audit schema is also used for non-decision lifecycle events; if a typed FK is desired, design it without introducing a cycle or a new lock-order inversion.

## 4. Trust-anchor lifecycle audit

Trust-anchor rotation, retirement, and emergency revocation are global security lifecycle events. They must use the same append-only audit/outbox transaction boundary, with `tenant_id IS NULL`, `actor_type='system'` where no human/service actor is attributable, and a stable `correlation_id`. The event details should identify the immutable trust-anchor tuple/version and lifecycle transition, but must not include private key material.

The lifecycle mutation must acquire identity locks before any authority locks. The audit/outbox trigger path must be inspected for implicit FK, index, trigger, and row-lock behavior. No lifecycle path may take an authority lock and later request a trust-anchor or challenge lock.

## 5. Lock-order and trigger implications

The current canonical authority migration has AFTER triggers that update tenant authority-state rows after source mutations and catalogue-state after catalogue mutations. Controlled callers must pre-acquire all rows those triggers will update before the first source write.

The experimental bridge is not compatible with this rule: it locks late-order state/version rows before establishing the complete earlier principal/tenant/membership lock set. Do not port its SQL or grants. The controlled authorization/provisioning API must be redesigned against the canonical migration and must derive all affected rows from protected identity state, never caller-asserted identity parameters.

The challenge INSERT itself does not establish a trust-anchor lock inversion merely because it precedes a later trust-anchor row lock: PostgreSQL relation lock modes are compatible in that shape. The final design must still test actual FK, trigger, unique-index, cleanup, and revocation paths using the production schema.

## 6. Required acceptance tests

On PostgreSQL 16 and 17, against the exact canonical migration plus the separately reviewed identity migration, with non-superuser least-privilege roles:

- Verify exact `xid8` captured by the decision equals the current top-level transaction ID.
- Verify decision, audit, outbox, challenge consumption, binding, and protected mutation commit or roll back atomically.
- Force audit and outbox failures independently and prove no partial protected mutation or evidence remains.
- Verify trust-anchor revocation versus verification in both lock-winner orders and confirm the lock is held through top-level transaction end.
- Verify challenge double-consumption, expiry, replay on another backend/xid, and rollback semantics.
- Verify no runtime role can directly read/write protected identity tables or mutate authority/audit evidence.
- Verify trigger-updated tenant/catalogue state rows were locked before the first source write.
- Capture deterministic blocker evidence, `pg_locks`, `pg_stat_activity`, backend PID, top-level xid, SQLSTATE, and committed row state.
- Verify key lifecycle events are auditable without tenant attribution and are exported through the same outbox path.

The fixture-only suite is not sufficient. Tests must execute the actual controlled functions and schema objects.

## 7. Open decisions before migration

1. Confirm `xid8` as the canonical top-level transaction identifier and specify operational retention/indexing expectations.
2. Select the assertion digest algorithm and exact binary encoding/version.
3. Decide whether full signed assertion bytes are retained, and if so, encryption, access, retention, and data-minimization controls.
4. Define whether denials commit a durable decision/audit record or roll back with the protected transaction; distinguish expected authorization denial from infrastructure failure.
5. Define the exact key-record version data type and migration/backfill treatment for existing decisions.
6. Confirm whether the audit `target_id` reference is sufficient or a typed decision reference is required.
7. Review global key lifecycle event actor attribution and correlation generation.
8. Approve the complete lock graph, including audit/outbox trigger and FK behavior.

Until these decisions and executable acceptance tests are complete, Gate A remains OPEN. No production DDL, runtime grants, deployment, release, or merge is authorized by this proposal.
