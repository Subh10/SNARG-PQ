# Gate A Trusted Trust-Anchor Registry Schema Contract

Status: **design-only candidate for security review**. This document proposes a relational contract; it does not add executable DDL, SQL functions, runtime grants, migration rollout, deployment, merge, or release.

Parent contract: `docs/security/TRUSTED_TRUST_ANCHOR_RESOLUTION_CONTRACT.md`.

## 1. Design constraints inherited from the canonical baseline

The canonical authority migration creates schema `snarg_control`, owned by `snarg_control_owner`, and uses UTF-8 plus C-collated exact-byte identity columns. It intentionally exposes no runtime authorization or provisioning API. The trust-anchor registry must be additive and must not silently change the existing fresh-install migration or claim an upgrade path.

The registry is a verifier trust boundary, not an application-managed key/value store. Callers cannot choose a public key, record version, lifecycle state, or trust decision.

## 2. Candidate relation: `snarg_control.trust_anchor_revisions`

One row represents one immutable registered key revision and its issuer/key-ID/audience scope.

| Column | Candidate type | Contract |
|---|---|---|
| `trust_anchor_id` | bigint identity primary key | Stable internal row identity; never caller-selected |
| `issuer` | text COLLATE "C" | Exact UTF-8 issuer bytes; 1–128 octets |
| `key_id` | text COLLATE "C" | Exact UTF-8 key identifier; approved Tenant Assertion v1 ASCII grammar; 1–64 octets |
| `audience` | text COLLATE "C" | Exact UTF-8 audience bytes; 1–128 octets |
| `record_version` | bigint | Positive, monotonically allocated revision within the exact scope |
| `signature_algorithm` | smallint | Explicit allow-listed protocol algorithm identifier; current v1 Ed25519 identifier is 1 |
| `public_key` | bytea | Exactly 32 bytes for Ed25519; public material only |
| `valid_from` | timestamptz | Inclusive lower bound |
| `valid_until` | timestamptz | Exclusive upper bound; strictly later than valid_from |
| `lifecycle_state` | text | `active`, `revoked`, or `retired`; only active rows may verify |
| `created_at` | timestamptz | Database-assigned creation time |
| `created_by_issuer` / `created_by_subject` | text COLLATE "C" | Authenticated actor attribution captured by the controlled registration interface; never caller-asserted free-form identity |
| `lifecycle_changed_at` | timestamptz nullable | Database-assigned time of terminal transition |
| `lifecycle_reason_code` | text nullable | Value from a separately approved reason-code registry |

Required constraints and indexes:

- Primary key on `trust_anchor_id`.
- Unique constraint on `(issuer, key_id, audience, record_version)`.
- Exact-byte C collation and byte-length constraints for issuer, key ID, and audience; reject NUL and invalid protocol grammar before insertion.
- `record_version > 0`; `valid_until > valid_from`; Ed25519 rows require algorithm ID 1 and a 32-byte public key.
- A resolver index beginning with `(issuer, key_id, audience)`, followed by lifecycle/validity columns needed by the locked lookup.
- A uniqueness guard must prevent two simultaneously eligible active revisions for the same exact `(issuer, key_id, audience)` tuple. Because the accepted overlap policy requires distinct key IDs, old and new revisions overlap using distinct key IDs, not duplicate active revisions under one tuple.
- No cascade deletion. Historical revisions are retained; revocation/retirement is terminal and recorded under the same row lock used by verification.

The immutable portion of a revision is its scope, version, algorithm, public key, validity interval, creator attribution, and creation time. Lifecycle may transition only once from `active` to `revoked` or `retired`; it cannot be reactivated or rewritten. If implementation review prefers a separate append-only lifecycle-event relation, it must preserve a single unambiguous locked eligibility decision and prove equivalent serialization.

## 3. Resolution and locking

The trusted verifier parses the exact signed assertion bytes, obtains issuer/key ID/audience from the verified protocol decoder, then selects the single eligible row by exact byte identity. It locks the selected row with a lock mode that conflicts with lifecycle updates and retains that lock until the caller's top-level transaction ends.

The resolver fails closed if no eligible row exists, more than one eligible row exists, the row is not active, or the database time is outside the half-open validity interval `[valid_from, valid_until)`. It must not select the newest row as a tie-breaker: ambiguity is a registry integrity failure, not a version-selection policy.

Registration creates a new immutable revision. Rotation overlap is achieved with distinct key IDs and explicit validity windows. Revocation/retirement updates only lifecycle fields under the same serialization protocol. No API may update key bytes, scope, version, or validity interval in place.

## 4. Controlled interface boundary

Candidate operations for later API design (names are placeholders, not approved SQL signatures):

- register a revision using authenticated actor context and protected administrative authorization;
- resolve and verify an assertion using only the database-resolved key;
- revoke or retire one exact revision with reason and actor attribution;
- inspect registry metadata through a separately authorized administrative read interface.

Runtime application roles receive no direct table SELECT/INSERT/UPDATE/DELETE privileges. They receive EXECUTE only on reviewed controlled interfaces. Functions that require elevated access must use a dedicated non-login owner, fixed `search_path`, explicit schema qualification, reviewed SECURITY DEFINER behavior, and explicit RLS semantics. The low-level extension verifier accepting a caller-supplied public key remains a primitive, not an authorization interface.

## 5. Foreign keys, triggers, and lock-graph constraints

The registry is a preparatory identity relation. It must not have foreign keys, triggers, cascades, or deferred constraints that reach tenant, principal, membership, catalogue, authorization-decision, audit, or outbox relations. This keeps trust-anchor resolution/revocation ahead of the canonical authority lock prefix and avoids hidden lock edges.

Audit events for registration/revocation are written atomically by the controlled interface, but the exact polymorphic linkage and audit/outbox lock order must be reconciled with the canonical audit trigger and outbox relation before executable DDL is approved. The existing outbox is durable staging only; it is not an exporter or worker.

## 6. Open decisions before executable DDL

1. Exact SQL API signatures, result types, SQLSTATE/error taxonomy, and transaction ownership.
2. Whether lifecycle transition metadata remains on the revision row or uses a separate append-only lifecycle-event table.
3. Exact actor/reason-code registry and bootstrap trust-anchor registration ceremony.
4. Version allocation mechanism and concurrency behavior for registrations.
5. Exact lock mode and READ COMMITTED re-read behavior after lock waits.
6. Additive migration ordering, rollback/recovery, backup/restore, and representative-copy procedure.
7. Independent review of owner roles, grants, SECURITY DEFINER, fixed search path, RLS, extension privilege separation, and full FK/trigger/index/deferred-constraint/outbox lock graph.

Challenge TTL, challenge entropy/encoding, and challenge cleanup are intentionally not selected by this registry contract.

## 7. Acceptance tests

PostgreSQL 16 and 17 tests must run through actual controlled interfaces as a non-owner runtime role and cover:

- exact-byte issuer/audience lookup and key-ID grammar;
- unregistered, wrong-issuer, wrong-audience, malformed-key, wrong-algorithm, expired, not-yet-valid, revoked, and retired records;
- duplicate/ambiguous eligible tuple rejection;
- overlapping old/new keys using distinct key IDs;
- attempted mutation of immutable revision fields and attempted lifecycle reactivation;
- concurrent verification versus revocation in both lock-winner orders;
- concurrent registration/version allocation;
- rollback, timeout, cancellation, pool reuse, audit failure, and outbox failure;
- denial of direct table access and unapproved low-level verifier use;
- proof that no registry FK/trigger/cascade/deferred constraint creates an edge into canonical authority relations.

Fixture-only owner-level tests do not satisfy acceptance.

Gate A remains OPEN until the actual trusted verifier, challenge, backend/transaction binding, and controlled authority APIs pass their adversarial acceptance suites and receive independent review.
