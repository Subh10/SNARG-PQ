# Gate A Review Note — Challenge Creation and Trust-Anchor Lock Ordering

Status: blocking review finding for PR #262. This note does not select or approve a production protocol.

## Finding

The proposed combined order in the reconciliation document is trust anchor → challenge → binding → canonical authority. However, the current phase matrix creates the challenge row before the broker signs, then later asks the verifier to lock the trust-anchor row.

In PostgreSQL, the transaction that inserts a challenge retains the relevant row/table locks until the top-level transaction ends. A later SELECT FOR SHARE on the trust-anchor row therefore acquires an earlier lock class after the transaction has already written/locked a later class. The document's own no-backward-lock rule is not satisfied by the proposed phase sequence.

This is not merely a wording issue. It means the combined order cannot be declared consistent until challenge issuance is reconciled with trust-anchor selection and revocation.

## Required resolution paths to evaluate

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

Until this issue is resolved, neither staged identity writes nor combined verifier-authorizer orchestration is approved. PR #262's combined lock order is provisional only. No verifier DDL or runtime grants should be implemented. Update PR #252/#253 and PR #260/#261 contracts only after a single coherent lock protocol has been reviewed against PostgreSQL 16 and 17.
