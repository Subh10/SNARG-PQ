# Gate A Review Note — Challenge Creation and Trust-Anchor Lock Ordering

Status: superseded by `GATE_A_POSTGRESQL_CHALLENGE_LOCK_SEMANTICS_CORRECTION.md`. The INSERT-only lock-inversion conclusion below is withdrawn; retain this file only as historical review context. No production protocol is approved.

## Historical finding — withdrawn

The earlier assertion that challenge INSERT necessarily creates a conflicting lock in a later global class before the verifier locks the trust anchor was incorrect. PostgreSQL relation-lock compatibility and the fact that the INSERTed challenge tuple and trust-anchor tuple are different rows mean that INSERT followed by trust-anchor `FOR SHARE` does not, by itself, prove a lock-order inversion. See `GATE_A_POSTGRESQL_CHALLENGE_LOCK_SEMANTICS_CORRECTION.md` for the corrected analysis.

## Historical candidate paths — not mandatory resolutions

The following paths were listed before the lock-semantics correction. They are not required merely to address the withdrawn INSERT-only finding; evaluate them only if the actual FK, trigger, cleanup, or lifecycle lock graph demonstrates a need.

### Previously listed paths

1. **Preselect and lock the trust anchor before challenge insertion.** The challenge API would need a trusted way to resolve the intended issuer/key/audience before the broker signs. Any caller-supplied key selector must be treated only as an untrusted lookup hint, then checked against the signed assertion and broker-authenticated context. Evaluate whether this leaks trust-anchor state, permits denial-of-service lock contention, or creates an unsafe signing-key oracle. The shared lock must be held through the protected transaction if it is the revocation serialization point.

2. **Separate key-revocation serialization from the challenge-row lock order.** Evaluate a dedicated per-key serialization primitive or immutable key-version/revocation epoch that allows verification and revocation to linearize without acquiring the trust-anchor row after challenge insertion. Prove that the primitive has a well-defined transaction lifetime, is collision-safe, is available on PG16/17, and cannot be bypassed by any key lifecycle path. Do not assume advisory locks are safe without a complete namespace, collision, privilege, and lifecycle analysis.

3. **Rework challenge storage/issuance.** Determine whether challenge issuance can avoid taking a conflicting persistent row lock while preserving same-backend, same-top-level-transaction, single-use semantics. Any proposal must account for PostgreSQL transaction ID assignment, rollback, backend termination, and connection-pool reuse. A committed challenge in a separate transaction is not acceptable if it breaks the top-level transaction binding.

## Mandatory lock-cycle analysis

For each candidate, draw and test both directions:
- verifier/challenge transaction versus emergency key revocation;
- challenge issuance versus key rotation/retirement;
- verifier versus challenge cleanup;
- concurrent verification attempts against the same key and distinct challenges;
- key lifecycle audit/outbox writes versus canonical authority locks.

The analysis must enumerate every row, table, advisory, and implicit FK/trigger lock, including locks retained from INSERT/UPDATE. Demonstrate that no cycle exists and that the intended winner/loser semantics are deterministic.

## Gate A disposition

The INSERT-only inversion claim is withdrawn. The actual PostgreSQL 16/17 lock graph still requires review across trust-anchor verification/revocation, challenge cleanup, all foreign keys, triggers, and audit/outbox paths. Neither staged identity writes nor combined verifier-authorizer orchestration is approved. No verifier DDL or runtime grants should be implemented until deterministic concurrency tests establish the final protocol.
