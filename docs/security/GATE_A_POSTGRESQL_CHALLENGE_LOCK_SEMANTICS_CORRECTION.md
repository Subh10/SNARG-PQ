# Gate A Correction — PostgreSQL Lock Semantics for Challenge Issuance

Status: corrective review note. This supersedes the specific lock-inversion conclusion in `GATE_A_CHALLENGE_TRUST_ANCHOR_LOCK_ORDER_REVIEW.md`; it does not approve production DDL or a verifier protocol.

## 1. Correction

The earlier note treated the challenge INSERT as though it necessarily acquired a globally conflicting "challenge lock class" that must precede a later trust-anchor row lock. That conclusion was too strong and is not established by the current SQL.

PostgreSQL distinguishes relation-level table locks from tuple-level row locks:

- An INSERT takes a `ROW EXCLUSIVE` relation lock on the challenge table and a tuple lock for the inserted row.
- A later `SELECT ... FOR SHARE` takes a `ROW SHARE` relation lock on the trust-anchor table and a row-level lock on the selected trust-anchor tuple.
- `ROW EXCLUSIVE` and `ROW SHARE` relation locks are compatible. The tuple locks concern different rows in different tables and do not conflict merely because the conceptual lock classes are ordered differently.

Therefore, an INSERT into `snarg_identity.challenges` followed by a row lock on `snarg_identity.trust_anchors` does **not**, by itself, demonstrate a lock-order inversion or deadlock cycle.

The current experimental PoC confirms the relevant shape: `issue_challenge()` inserts into `snarg_identity.challenges`; `verify_assertion()` later reads `snarg_identity.trusted_keys`. Those tables have no foreign key or trigger connecting the two operations in this PoC. The PoC's key lookup is an ordinary unlocked SELECT, so it does not establish revocation serialization either.

## 2. What still needs proof

The correction does not make the production design safe by itself. The following paths could introduce real conflicts and must be inspected in the eventual production schema:

1. A challenge INSERT trigger that locks or updates a trust-anchor row, or a trust-anchor lifecycle trigger that locks challenge rows.
2. A foreign key from challenge to trust-anchor records. PostgreSQL's referential-integrity check can acquire a key-share lock on the referenced trust-anchor row during INSERT; its interaction with key rotation/deletion/update must be explicit.
3. Cleanup that locks challenge rows and then requests trust-anchor locks, while another path locks trust anchors and then challenges.
4. Key lifecycle audit/outbox triggers that acquire canonical authority locks, followed by any path that requests identity locks after authority locks.
5. Unique-index conflicts, FK cascades, or other implicit locks that cause two transactions to wait on shared objects in opposite order.

The eventual lock graph must include relation locks, tuple locks, FK checks, unique-index conflict handling, triggers, and advisory locks—not just the order of explicit `SELECT FOR UPDATE` statements.

## 3. Implications for the candidate designs

- **Do not require preselecting/locking the trust anchor before challenge INSERT solely to satisfy the earlier claimed inversion.** The INSERT alone does not establish that inversion. Adding a caller-selectable trust-anchor hint may create avoidable denial-of-service and key-selection complexity.
- Verification still needs a real revocation serialization point. An ordinary unlocked SELECT of an `active` flag, as in the PoC, is insufficient if emergency revocation must serialize against in-flight verification.
- A verifier may lock the trust-anchor row during verification and retain that lock through the protected transaction, provided the complete transaction lock graph—including revocation, cleanup, triggers, and FKs—proves no cycle.
- An alternative immutable key-version/revocation-epoch design remains possible, but should be justified by a concrete contention or lifecycle requirement, not by the disproven INSERT-only inversion.

## 4. Required tests before Gate A can close

On PostgreSQL 16 and 17, use two or more independent sessions and deterministic lock handshakes to test:

- challenge INSERT followed by trust-anchor `FOR SHARE` against concurrent trust-anchor revocation;
- revocation-first versus verifier-first outcomes and the documented linearization point;
- challenge cleanup versus verification, including expired and still-live challenges;
- key rotation/retirement versus challenge issuance and verification;
- every actual FK/trigger/outbox path in the proposed schema;
- bounded transaction lifetime, cancellation, backend termination, and pool reuse.

For each test, record the exact relation/tuple/advisory locks acquired and prove either a deterministic wait/winner or a bounded fail-closed outcome. A lock-order document alone is not acceptance evidence.

## 5. Gate A disposition

The earlier note's claim that challenge INSERT necessarily violates the trust-anchor → challenge order is withdrawn. The broader requirement remains: prove the actual PostgreSQL lock graph for the final schema and every lifecycle/cleanup path. No production DDL, runtime grants, deployment, or merge is authorized by this correction.
