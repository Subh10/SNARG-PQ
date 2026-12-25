# Gate A Evidence and Actor Attribution — Closure Decisions

Status: proposed follow-up to PR #263. Documentation only. This document records decisions required before production schema or verifier implementation; it does not authorize DDL, grants, deployment, release, or merge.

## 1. Trusted global system-actor attribution

An opaque actor handle is an identifier, not proof of authority. Possession of a handle must not let a caller impersonate another component.

Before implementation, define a non-caller-forgeable binding between the invoking control-plane component and its approved system actor record. The binding must be established by a trusted boundary (for example, distinct authenticated database roles or a separately authenticated service identity), not by request parameters, arbitrary session settings, HTTP headers, or caller-selected issuer/subject strings.

The protected resolver must:
- accept only the minimum opaque reference needed by the trusted boundary;
- derive issuer, subject, actor type, and allowed lifecycle event classes from protected deployment-owned records;
- verify that the invoking database/service identity is authorized for that record and event class;
- reject unknown, disabled, cross-component, and tenant-scoped misuse;
- prevent application runtime roles from inserting or modifying registry records;
- emit the resolved immutable actor identity into the same audit/outbox transaction as the lifecycle mutation.

A SECURITY DEFINER function must not treat its own effective owner identity as proof of the original caller. Its ownership, session/authentication model, search_path, execute grants, and caller authentication must be reviewed explicitly. Tenant-scoped service and worker operations continue to use their canonical tenant principals; the global system actor is not an authorization bypass.

## 2. Decision-to-audit linkage

For every committed authorization decision, require exactly one corresponding audit event with:
- `target_type = 'authorization_decision'`;
- `target_id` equal to the generated `decision_id`;
- the same tenant (where applicable), correlation ID, actor attribution, outcome, and transaction evidence reference.

The audit/outbox path must be idempotent with respect to the decision identity and must not permit a caller to fabricate a target reference. The existing audit table also supports non-decision lifecycle events, so do not add a blanket FK or uniqueness rule until its impact on those event types and the lock graph is reviewed. Prefer a typed relation or constrained reference if a simple target pair cannot enforce integrity safely.

Acceptance must prove: no committed decision without its audit event; no decision audit event referencing a missing or mismatched decision; exactly one outbox event for each audit event; and rollback of all three records when any required insert/trigger fails.

## 3. Immutable verifier evidence storage

The current proposal has not selected between typed columns on `authorization_decisions` and a dedicated immutable evidence relation. Do not treat JSON details as authoritative verifier evidence.

Select one representation before DDL using these requirements:
- decision and evidence are committed or rolled back atomically;
- evidence is one-to-one with the decision and cannot be updated or deleted by runtime roles;
- the database derives the top-level transaction identity from `pg_current_xact_id()` within the protected transaction;
- the record identifies assertion protocol/version, algorithm, trust-anchor issuer/key/audience and immutable key-record version, verifier result, and digest algorithm/version;
- tenant authorization epoch, catalogue version, and exact scope version remain distinct from transaction and correlation identifiers;
- no private key, bearer credential, or full signed assertion is retained by default;
- legacy decisions are explicitly marked `legacy_unverified`; no transaction ID, digest, or verifier outcome is fabricated for historical rows.

If a separate relation is selected, define its FK, uniqueness, insertion ownership, audit linkage, retention, and lock behavior. If typed columns are selected, define nullability and a safe legacy migration strategy. Either option must be covered by least-privilege and concurrent rollback tests.

## 4. Canonical digest framing

The digest must be computed over exact received signed bytes, not parsed and reserialized claims. Before implementation, publish a versioned byte-level test-vector specification that fixes:
- a domain-separation label and its encoding;
- protocol/envelope version;
- exact payload byte sequence;
- detached-signature byte sequence;
- length-prefix or other unambiguous framing, byte order, and integer widths;
- digest algorithm identifier and output encoding;
- rejection behavior for malformed, truncated, non-canonical, or unsupported envelopes.

The specification must include positive vectors and negative mutation vectors. Any change to framing or digest algorithm requires a new evidence-format version. The verifier computes the digest; callers cannot supply or override it.

## 5. Model A and canonical lock-order reconciliation

PR #262 selects Model A only as a design direction. Its three preparatory identity writes (challenge issuance, challenge consumption, verified-binding creation) remain a narrow exception and must not touch canonical authority objects or trigger cross-class side effects.

Before executable implementation, reconcile this exception into the canonical PR #252/#253 lock contracts. The final lock graph must include:
- trust-anchor verification and revocation;
- challenge and binding operations and cleanup;
- principal, tenant, membership, catalogue, and tenant-authority-state locks;
- audit and outbox triggers, foreign keys, unique-index conflicts, and cascades;
- global actor registry lookup and lifecycle mutation;
- cancellation, backend termination, transaction rollback, and pool reuse.

No operation may acquire an earlier lock class after a later class. All canonical authority mutations must acquire their complete canonical lock set before the first authority write. The preparatory identity exception does not weaken that rule.

## 6. Required closure evidence

Gate A cannot close on documentation review or fixture-only lock tests. On PostgreSQL 16 and 17, using the exact canonical plus identity migrations and non-superuser least-privilege roles, acceptance must demonstrate:

1. Global actor spoofing fails, including cross-component handle substitution and forged session/request metadata.
2. Tenant service/worker actions are attributed to canonical tenant principals and cannot use global lifecycle authority.
3. Decision, evidence, audit, outbox, challenge consumption, binding, and protected mutation have the specified atomic commit/rollback behavior.
4. Decision/audit linkage is exact and one-to-one; outbox publication is transactionally coupled.
5. The captured top-level `xid8` matches the live transaction and cannot be caller-selected.
6. Digest vectors match byte-for-byte; altered framing, payload, signature, version, or algorithm fails closed.
7. Trust-anchor revocation, challenge replay/cleanup, binding reuse, principal/membership revocation, provisioning, and catalogue mutation are tested in both winner orders with deterministic barriers.
8. Audit/outbox failures and infrastructure failures roll back the entire protected transaction; expected authorization denials follow the separately approved durable-denial contract.
9. Legacy rows remain explicitly unverified and are not misrepresented as having verifier evidence.
10. Runtime roles cannot bypass protected functions or mutate actor registry, identity, decision, evidence, audit, or outbox state.
11. Tests record actual blockers, relevant PostgreSQL locks, backend identity, top-level xid, SQLSTATE, final committed state, and rollback state.
12. Repeated schedules pass on both PostgreSQL major versions against the exact migration/schema checksum.

## 7. Gate disposition

Until the decisions above are reconciled into the canonical contracts and the executable acceptance suite passes, Gate A remains OPEN. This document adds no SQL, migration, function, verifier, broker, runtime grant, deployment, or release capability. All stacked PRs remain subject to separate review; no merge is authorized.
