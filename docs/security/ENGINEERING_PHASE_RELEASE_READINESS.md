# AEGIS-PQ engineering phase release-readiness record

**Status:** engineering evidence snapshot; not a production release approval.
**Evidence baseline:** PR #119 exact head `7fb576c55556e21d9ff3209f971d2b7a82dccfcc`.
**Snapshot date:** 2026-12-14.

## Purpose

This record consolidates the evidence and limitations at the end of the current stacked-security integration phase. It is intended to make the next review decision reproducible. It does not certify the repository, the Marketplace Action, the experimental cryptographic code, or any deployment as production-ready.

## Exact-head automation evidence

The following seven GitHub Actions workflow runs were associated with the exact PR #119 head SHA above. All completed with conclusion `success`:

| Workflow | Run ID | Result |
|---|---:|---|
| Marketplace Action | 49176480924 | success |
| Released Action install smoke test | 49176480988 | success |
| Integrate feature isolation | 49176480922 | success |
| Rustls hybrid TLS 1.3 experiment | 49176480915 | success |
| OpenSSL ML-KEM interoperability | 49176481084 | success |
| CI | 49176480937 | success |
| Integrate API fuzz smoke | 49176480911 | success |

The CI run passed formatting, lint, tests, PostgreSQL migration/tenant-isolation contracts, and Rust 1.87 MSRV tests. The Rustls/PostgreSQL integration, OpenSSL ML-KEM interoperability, feature isolation, bounded API fuzz smoke, Marketplace Action, and released-action install smoke workflows also completed successfully on this exact head.

These PR #119 workflow-run results are tied to its exact head. Historical PR #120 documentation-head validation on `8a860b315241fe2fd2517b835a4f4bb73b272824` also passed six applicable workflows before the subsequent base synchronization; those historical runs are not evidence for the rebased PR #120 head:

| Workflow | Run ID | Result |
|---|---:|---|
| Marketplace Action | 49107837579 | success |
| Released Action install smoke test | 49107837583 | success |
| Integrate feature isolation | 49107837669 | success |
| OpenSSL ML-KEM interoperability | 49107837714 | success |
| CI | 49107837641 | success |
| Integrate API fuzz smoke | 49107837627 | success |

The PR #120 CI workflow completed its formatting, lint, test, PostgreSQL migration/tenant-isolation, and Rust 1.87 MSRV jobs successfully. These results validate this documentation/evidence commit only; they do not establish independent security assurance or production readiness.

## Integrated work covered by PR #119

- Combines workload issuer/workload/certificate lifecycle operations with the verified service-principal worker-lease API.
- Reconciles PostgreSQL migration numbering: tenant-scoped model-policy registry is migration 0009; immutable workload-certificate trust identity is migration 0010. The exact-head PostgreSQL workflow applies both in sequence and passes the associated model-policy and certificate-identity contract tests.
- Adds a regression assertion to the model-policy PostgreSQL smoke test: a draft model-policy revision cannot be revoked directly before publication. This commit adds the regression test; it does not change the migration SQL itself.
- The model-policy registry stores revisions and agent bindings but does not itself enforce model-policy decisions in runtime dispatch.
- Binds worker lease claim and renewal to a verified service principal rather than caller-supplied tenant/worker strings.
- Requires an active agent and an active service invocation binding for the verified worker subject, in the same tenant and environment, before a worker can claim an intent; unbound and wrong-environment service principals are rejected by regression coverage.
- Requires expired-dispatch recovery to receive a verified service principal, rejects human principals, and derives tenant scope from the verified principal rather than a raw tenant argument.
- Adds PostgreSQL-backed lifecycle, tenant-boundary, concurrency, audit-atomicity, worker-binding, and certificate identity immutability coverage.
- Enforces immutable certificate trust identity and parent references at the database layer. Certificate rotation creates a new row; operational registration validity windows remain lifecycle-mutable.
- Preserves the dispatch boundary as a durable authorization/state transition. It does not perform provider network I/O.

## Security and product limitations

The following are explicit non-claims and remain release blockers for any production security positioning:

1. **No production worker authentication ingress.** The verified principal abstraction exists, but the complete production authentication-to-principal construction and worker-ingress path is not implemented. Its constructor remains a crate-private trusted-context seam.
2. **Tenant-scoped recovery authority.** A verified service principal can recover expired dispatches in its tenant. This is not a production worker-ingress implementation or a finer-grained per-agent recovery authorization policy.
3. **No production PKI.** No production certificate issuance, trust-anchor operations, key custody, revocation distribution, rotation service, or deployment topology has been demonstrated.
4. **No provider execution boundary.** The current lifecycle/dispatch experiment has no provider transport adapter or provider-attempt ledger integration. A transition to `dispatching` is not a provider call.
5. **Incomplete lifecycle race matrix.** Issuer and verifier-profile dispatch-first races are covered; broader dispatch-first coverage across every lifecycle entity and multi-entity lifecycle orchestration still needs review. Runtime model-policy enforcement in dispatch is also not implemented.
6. **No independent security assurance.** Passing automated tests and code review in this repository are not an independent cryptographic or product security audit.
7. **No formal cryptographic validation.** NIST sample-vector comparisons and OpenSSL interoperability do not establish ACVP validation, FIPS 140 validation, certification, or side-channel resistance.
8. **No production deployment evidence.** No operational SLOs, backup/restore, failover, key recovery, incident response, production monitoring, or penetration assessment are established by these experiments.
9. **Inventory Action scope remains narrow.** The Marketplace Action classifies selected dependency names; it is not source-level cryptographic verification, runtime algorithm detection, vulnerability scanning, or a quantum-safety verdict.

## Latest PR #119 remediation

The final cumulative review found that worker claim eligibility did not bind the service invocation binding's environment to the agent's environment. PR #119 fixes this by joining the active agent and binding on tenant, agent, and environment. A PostgreSQL regression fixture creates a valid service binding in `production` for an agent in `test` and asserts that the mismatched worker cannot claim the intent. This closes the identified cross-environment claim gap at the claim boundary; it does not imply provider dispatch or production ingress exists.

All seven PR #119 workflows passed on exact head `7fb576c55556e21d9ff3209f971d2b7a82dccfcc` (run IDs listed above).

## Required checks for PR #120

- [x] Review this evidence record against the exact PR #119 head and linked workflow runs.
- [x] Confirm the lifecycle milestone document cites the same exact-head evidence and does not retain stale SHAs or check counts.
- [ ] Re-run all applicable workflows on PR #120's new exact head after synchronizing it with the latest PR #119 base.
- [ ] Review the complete cumulative diff from the intended integration base, not only the documentation delta.
- [ ] Review migration ordering (0008 → 0009 → 0010), migration repeatability, and disposable-database behavior.
- [ ] Reconcile outstanding lifecycle race and provider-boundary limitations without claiming unimplemented coverage.
- [ ] Obtain an independent security review before any merge or production security claim.
- [ ] Keep the PR draft and unmerged until the user explicitly authorizes a merge.

## Release decision

**Current decision: not approved for production security use.** The current phase has useful, reproducible engineering evidence and passing exact-head automation on PR #119, but the limitations above remain. A documentation/evidence milestone cannot convert those gaps into completed capabilities. The project should continue to describe the cryptographic and trust-lifecycle work as experimental until the corresponding production boundaries and independent reviews exist.
