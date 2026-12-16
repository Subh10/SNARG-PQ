# SNARG-PQ engineering phase release-readiness record

**Status:** engineering evidence snapshot; not a production release approval.
**Evidence baseline:** PR #119 current head `d60d4bf2411c2f18e092a07d1d627eba6fba16ce`; PR #120 validated code-and-migration head `d498eac70de052bcfb652fc6342a8c443d0891ab`.
**Snapshot date:** 2026-12-14.

## Purpose

This record consolidates the evidence and limitations at the end of the current stacked-security integration phase. It is intended to make the next review decision reproducible. It does not certify the repository, the Marketplace Action, the experimental cryptographic code, or any deployment as production-ready.

## Exact-head automation evidence

PR #119 current head `d60d4bf2411c2f18e092a07d1d627eba6fba16ce` has seven applicable GitHub Actions runs, all completed with conclusion `success`:

| Workflow | Run ID | Result |
|---|---:|---|
| Marketplace Action | 49180105794 | success |
| Released Action install smoke test | 49180105910 | success |
| Integrate feature isolation | 49180105884 | success |
| CI | 49180105909 | success |
| OpenSSL ML-KEM interoperability | 49180105906 | success |
| Rustls hybrid TLS 1.3 experiment | 49180105813 | success |
| Integrate API fuzz smoke | 49180105800 | success |

PR #120 code-and-migration head `d498eac70de052bcfb652fc6342a8c443d0891ab` has seven applicable GitHub Actions runs, all completed with conclusion `success`:

| Workflow | Run ID | Result |
|---|---:|---|
| Rustls hybrid TLS 1.3 experiment | 49198815481 | success |
| Released Action install smoke test | 49198815444 | success |
| Integrate feature isolation | 49198815443 | success |
| Marketplace Action | 49198815424 | success |
| Integrate API fuzz smoke | 49198815452 | success |
| CI | 49198815458 | success |
| OpenSSL ML-KEM interoperability | 49198815445 | success |

The PostgreSQL agent-authority migration contract passed within the Rustls workflow, including applying migration 0009 and validating model-policy lifecycle, tenant isolation, certificate identity immutability, and durable execution repository integration. The API fuzz workflow built its targets and completed bounded AEAD-open, authenticated AEAD round-trip, HKDF-bounds, and ML-KEM decapsulation campaigns successfully. These are exact-head automated results, not independent security assurance or production readiness.

## PR #120 cumulative diff scope

The cumulative PR #120 diff against its current base `7fb576c55556e21d9ff3209f971d2b7a82dccfcc` contains seven changed files, including both documentation and substantive code/configuration changes:

- `.github/workflows/rustls-hybrid-tls13-experiment.yml`: replaces package installation with runner prerequisite checks.
- `docs/security/ENGINEERING_PHASE_RELEASE_READINESS.md`: this evidence record.
- `docs/security/trust-lifecycle-concurrency-milestone.md`: lifecycle evidence updates.
- `experiments/rustls-hybrid-tls13/migrations/postgresql/0009_agent_model_policy_registry.sql`: adds a database-side SHA-256 digest check and creates the `pgcrypto` extension if absent.
- `experiments/rustls-hybrid-tls13/migrations/postgresql/README.md`: documents the extension privilege requirement.
- `experiments/rustls-hybrid-tls13/src/postgres_execution_repository.rs`: binds invocation checks to agent environment and revalidates active agent/service binding before lease renewal.
- `experiments/rustls-hybrid-tls13/tests/postgresql_model_policy_smoke.sh`: computes canonical JSONB digests and verifies that mismatched digests are rejected.

Therefore PR #120 is not documentation-only. The seven exact-head workflows passed, including PostgreSQL migration and API fuzz coverage. The pgcrypto migration now requests installation in schema `public` and fails clearly if an existing installation is elsewhere; its PostgreSQL migration contract passed. This does not eliminate deployment privilege assumptions: the migration role must be permitted to install the trusted extension in `public`, or an administrator must preinstall it there. Application writers must still use PostgreSQL's canonical JSONB text when calculating the digest.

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

All seven PR #119 workflows passed on exact current head `d60d4bf2411c2f18e092a07d1d627eba6fba16ce` (run IDs listed above).

## Required checks for PR #120

- [x] Reconcile PR #119 evidence to its current exact head and seven successful workflow runs.
- [x] Reconcile PR #120 code-and-migration evidence to exact head `d498eac70de052bcfb652fc6342a8c443d0891ab` and seven successful workflow runs, including PostgreSQL migration contract and bounded API fuzz campaigns.
- [x] Identify the full seven-file cumulative PR #120 diff; it includes substantive SQL, Rust, shell-test, and workflow changes.
- [x] Review migration privilege/deployment assumptions: migration enforces `pgcrypto` in `public`; deployers must grant the migration role appropriate permission or preinstall the extension.
- [ ] Verify every production/application policy writer computes the digest from PostgreSQL's canonical JSONB text; the current smoke test validates the database contract, not all future writers.
- [ ] Review lease-renewal lock ordering and race behavior.
- [ ] Confirm runner prerequisite assumptions across supported GitHub-hosted runners.
- [ ] Review migration ordering (0008 → 0009 → 0010), migration repeatability, and disposable-database behavior.
- [ ] Reconcile outstanding lifecycle race and provider-boundary limitations without claiming unimplemented coverage.
- [ ] Obtain an independent security review before any merge or production security claim.
- [ ] Keep the PR draft and unmerged until the user explicitly authorizes a merge.

## Release decision

**Current decision: not approved for production security use.** The current phase has useful, reproducible engineering evidence and passing exact-head automation on PR #119, but the limitations above remain. A documentation/evidence milestone cannot convert those gaps into completed capabilities. The project should continue to describe the cryptographic and trust-lifecycle work as experimental until the corresponding production boundaries and independent reviews exist.
