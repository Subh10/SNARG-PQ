# Gate A Trust-Anchor Lifecycle Actor and Reason Contract

Status: **proposed security decision record for review**. This document resolves the actor-attribution and reason-code questions at the contract level only. It does not add executable DDL, SQL functions, runtime grants, migration rollout, deployment, merge, or release.

Parents:
- `docs/security/GATE_A_TRUST_ANCHOR_REGISTRY_SCHEMA_CONTRACT.md`
- `docs/security/GATE_A_TRUST_ANCHOR_RESOLVER_LOCKING_SEMANTICS.md`

## 1. Existing audit-schema constraints

The canonical `snarg_control.authority_audit` relation requires non-empty `actor_issuer` and `actor_subject`, and permits actor types `human`, `service`, `worker`, and `system`. It also requires event type, target type/ID, decision, reason code, and correlation ID. Audit rows are append-only; an AFTER INSERT trigger creates the outbox row in the same transaction.

Global trust-anchor lifecycle events have no tenant owner and therefore use `tenant_id = NULL`. A global event still requires a real actor attribution and a reason code. The fact that `system` is an allowed actor_type does not itself define a safe system identity.

## 2. Proposed actor-attribution rule

### 2.1 Normal online lifecycle operations

Registration, revocation, and retirement through online controlled APIs MUST carry an authenticated initiating actor derived from the same trusted transaction-bound identity path used by authorization:

- actor issuer and subject are copied from the verified, database-bound identity result;
- actor type is derived from the trusted principal record, not caller input;
- actor attribution is not accepted as free-form function parameters;
- the operation fails closed if the initiating actor cannot be established or is not authorized for the specific global lifecycle action.

A caller cannot claim to be a different administrator by supplying `actor_issuer`, `actor_subject`, or `actor_type`.

The trust-anchor record's `created_by_issuer` and `created_by_subject` fields must use the same trusted actor values. Audit and registry attribution must be written atomically with the lifecycle mutation and outbox enqueue.

### 2.2 Bootstrap and recovery ceremony

Initial trust-anchor bootstrap is a root-of-trust operation and cannot assume that an ordinary trust anchor already exists. It MUST use a separately reviewed bootstrap ceremony, not an implicit runtime bypass.

The ceremony must produce an authenticated, attributable operator identity and tamper-evident evidence outside the database before the first trust anchor is accepted. The exact ceremony, operator identity mapping, approval quorum, key custody, recovery process, and evidence format remain unresolved review items.

Do not invent a placeholder `system` issuer/subject, reuse a tenant principal without proof, or silently insert a hard-coded default actor. If the bootstrap ceremony cannot provide the required actor tuple, the operation must not proceed.

### 2.3 Automated operations

A worker may initiate a lifecycle operation only when it has its own registered service/worker principal and a verified transaction-bound identity. Its actor attribution identifies that service/worker principal; it must not impersonate the human who originally scheduled the task.

The existing `system` actor_type is not a generic fallback for missing identity. Any future narrowly scoped system-initiated operation requires a separately approved stable system identity, authenticated invocation mechanism, purpose limitation, and audit policy.

## 3. Reason-code contract

Reason codes are machine-readable, bounded identifiers selected from an approved operation-specific allow-list. They are not free-form text and must not contain secrets, personal data, key material, or arbitrary operator notes.

The controlled API derives the allowed set from the operation:
- registration: approved onboarding/provisioning reasons;
- revocation: approved compromise, suspected compromise, administrative withdrawal, or policy reasons;
- retirement: planned rotation completion or end-of-life reasons.

These are semantic categories, not final literal codes. The final code vocabulary and descriptions require independent security and operations review before DDL/API implementation.

Requirements:

1. A code is valid only for its specific lifecycle operation.
2. The caller cannot select a code outside the approved operation-specific set.
3. The database/API rejects unknown, inactive, or operation-mismatched codes.
4. A reason code is immutable once used in an audit event; changing a description must not change historical meaning.
5. Retiring a reason code prevents new use but does not rewrite historical audit rows.
6. Free-form explanation, if later required, is a separate bounded field with explicit data-classification, redaction, retention, and export rules. It is not a substitute for the reason code.

## 4. Registry representation options

The implementation review must choose one representation and document its lock implications:

**Option A — version-controlled API allow-list.** Keep the small reason vocabulary in the reviewed application/SQL API release. The API validates operation-to-code mapping before writing. This avoids another mutable database relation but requires coordinated API rollout and explicit compatibility handling.

**Option B — immutable database reason catalogue.** Store code, operation, stable semantic identifier, description/version, and active-for-new-use state in a protected catalogue. Runtime roles have no direct table access. Controlled functions validate codes through a reviewed read path. Catalogue changes require an audited administrative path and must be included in the global lock graph.

Neither option is selected by this document. Do not create an ad hoc mutable reason table or allow arbitrary text until one option is approved.

## 5. Atomic event requirements

For each successful registration, revocation, or retirement:

- update/insert the trust-anchor revision under the approved identity lock protocol;
- write exactly one corresponding append-only audit event with `tenant_id = NULL`;
- use the exact authenticated actor issuer, subject, and derived actor type;
- write an operation-specific event type and target identifying the immutable trust-anchor revision;
- write the approved reason code;
- use one correlation ID shared by the lifecycle operation and audit event;
- enqueue exactly one outbox event through the existing audit trigger;
- commit all effects together.

If the audit insert or outbox trigger fails, the lifecycle mutation must roll back. If the lifecycle mutation fails, no audit/outbox event may remain. Audit details contain only minimal non-secret metadata: immutable record ID/version, issuer/key ID/audience identifiers as permitted by data classification, lifecycle transition, and reason code. Never include private keys, secret bootstrap material, or full signed assertions.

The exact `event_type`, `target_type`, and `target_id` literals must be finalized in the API/event taxonomy review. They must be stable and documented before production use.

## 6. Required negative and adversarial tests

On PostgreSQL 16 and 17, through actual controlled interfaces under a non-owner runtime role:

1. Caller-supplied actor issuer/subject/type cannot override verified actor identity.
2. Missing or unverifiable actor causes lifecycle operation failure with no registry, audit, or outbox mutation.
3. A human actor cannot perform an operation outside its protected administrative authority.
4. A worker actor is recorded as the worker principal and cannot impersonate the scheduling human.
5. Bootstrap fails without the separately approved ceremony evidence and attributable operator identity.
6. No implicit or hard-coded `system` actor is accepted as a fallback.
7. Unknown, inactive, and operation-mismatched reason codes are rejected.
8. Historical reason-code meaning remains stable after a code is retired or description is revised.
9. Lifecycle mutation, audit insert, and outbox enqueue commit atomically.
10. Forced audit and outbox failures roll back the lifecycle mutation.
11. Runtime roles cannot directly insert audit/outbox rows or mutate trust-anchor records.
12. Audit/outbox lock behavior does not reverse the approved trust-anchor and authority lock order.

Capture actor identity source, actor type, reason code, event/target identifiers, backend PID, top-level XID, SQLSTATE, lock/blocker relationships, and committed registry/audit/outbox state.

Fixture-only owner-level tests do not satisfy acceptance.

## 7. Decisions still required

Before executable DDL or runtime grants, reviewers must approve:
- bootstrap ceremony, quorum, operator identity mapping, evidence storage, and recovery;
- exact operation-specific reason-code vocabulary and whether Option A or B is used;
- exact event type, target type, target ID, and correlation ID conventions;
- authorization policy for global trust-anchor administration;
- whether and how a separately approved system identity can ever initiate lifecycle work;
- complete audit/outbox worker lock graph and independent security review.

Gate A remains OPEN until these decisions are implemented and tested through controlled interfaces on PostgreSQL 16 and 17 under least-privilege roles.
