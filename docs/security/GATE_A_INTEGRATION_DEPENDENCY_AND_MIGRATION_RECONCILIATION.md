# Gate A Integration Dependency and Migration Reconciliation

Status: **integration review artifact**. This document records verified branch and migration dependencies. It is not executable DDL, an approval to rebase/merge, or authorization for grants, migration rollout, deployment, or release.

## 1. Why this reconciliation is required

The Gate A design is spread across several open draft PR stacks. A document can describe a property that is implemented on a parallel branch but absent from its own ancestry. That is a material review hazard: reviewers may believe the canonical migration already satisfies an identity rule when the migration actually present in the tested branch does not.

The current schema proposal in PR #279 is based on PR #278, whose base is PR #262. PR #262's migration baseline is the canonical authority migration from the earlier authority stack. The byte-exact storage correction in PR #276 is a separate stack based on PR #251. It is therefore not present in PR #279's current ancestry.

Likewise, the PostgreSQL typed-claims provider work in PR #277 is stacked on PR #273, which is stacked on the provider work in PR #256. That provider stack is not integrated into the PR #279 ancestry merely because both stacks describe the same Gate A design.

## 2. Concrete schema mismatch in the migration used by the Gate A lock-graph branch

The canonical migration at `services/snarg-pq-migrator/migrations/0001_canonical_authority.sql`, as fetched from branch `security/identity-authority-lock-reconciliation`, contains these pre-correction identity rules:

- `tenants.tenant_id` is restricted by an ASCII regular expression.
- `principals.issuer` and `principals.subject` use character-count bounds (`length(...)`) rather than UTF-8 octet bounds.
- Identity columns and tenant references do not yet consistently declare the `C` collation.

PR #276 proposes the corresponding corrections: UTF-8 database encoding, byte-exact `C` collation, protocol-aligned octet bounds, and PG16/17 exact-byte conformance tests. However, PR #276 is not an ancestor of PR #279 today.

**Required consequence:** PR #279's logical schema must not be treated as validated against the corrected identity-storage contract until the integration stack contains PR #276's changes (or an independently reviewed equivalent) and the resulting migration is tested as one combined artifact. The fresh-install migration and any deployed-schema upgrade path must remain separate review items.

## 3. Current provider/claims dependency boundary

The implementation stack is distinct:

1. PR #256: isolated PostgreSQL Ed25519 verifier provider.
2. PR #273: shared Rust verified-claims result.
3. PR #277: typed PostgreSQL claims result built on PR #273.

The trusted trust-anchor and transaction-binding design in PRs #278-279 must consume only a verified claims interface whose exact bytes and digest are preserved. It must still resolve the key from protected database trust-anchor state. Neither the low-level caller-key verifier in PR #256 nor the typed caller-key verifier in PR #277 establishes trust-anchor provenance or authorization.

**Required consequence:** when the stacks are eventually integrated, tests must prove that the trusted SQL path cannot accept a caller-selected key/version or turn direct invocation of either low-level verifier into an authorization capability. CI green on a provider branch does not establish that boundary.

## 4. Outbox worker evidence boundary

The canonical migration defines `authority_audit_outbox` and an AFTER INSERT trigger that inserts an outbox row atomically with the audit row. The migration explicitly states that no broker, API, worker, provisioner, or runtime grants are issued there.

The migration therefore establishes the audit-to-outbox enqueue edge, but it does **not** establish an implemented exporter's claim/lease/update behavior or its lock order. A design statement that an exporter must not reverse the global lock order is a requirement, not evidence about a worker that has not been inspected.

Before approving the global lock graph, identify the actual worker implementation and inspect its transaction boundaries, row-claim strategy (including any use of `SKIP LOCKED`), retry/error updates, and whether it ever requests authority, audit, trust-anchor, challenge, or binding locks after claiming outbox rows. If no worker exists yet, record it as not implemented and specify/test its future contract independently; do not invent a lock path.

## 5. Required integration sequence before executable Gate A DDL

1. Reconcile the canonical authority migration with PR #276's exact-byte identity rules, preserving fresh-install versus upgrade semantics.
2. Integrate and review the provider/claims stack (#256 → #273 → #277) without changing its primitive-only trust boundary.
3. Re-run migration catalog inspection and PG16/17 lock tests against the combined ancestry, not isolated branch snapshots.
4. Inventory all actual SQL functions, triggers, foreign keys, unique indexes, deferred constraints, runtime roles, and worker code from the integrated tree.
5. Resolve the tenant-creation advisory-lock design, system actor/reason-code registry, trust-anchor version allocation, challenge lifecycle/cleanup, and exact SQL API contract.
6. Only then prepare additive executable DDL and controlled SQL interfaces on a new integration branch, with non-owner role tests and independent review.

No step in this sequence authorizes merging the existing draft PRs. Preserve them as reviewable proposals until the complete dependency stack is internally consistent and independently reviewed.

## 6. Gate status

Gate A remains **OPEN**. PR #279 is a useful logical schema reconciliation, but its current ancestry does not include the byte-exact canonical storage correction, and the actual outbox exporter lock behavior is not evidenced by the migration. The provider/claims stack also remains separate and primitive-only.

No production migration, runtime grants, deployment, merge, or release is authorized by this document.
