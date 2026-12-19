# SNARG-PQ Independent Verification

SNARG-PQ welcomes independent review from security researchers, cryptography engineers, PostgreSQL specialists, Rust developers, and security teams.

- Repository: https://github.com/Subh10/SNARG-PQ
- Public verification call: https://github.com/Subh10/SNARG-PQ/issues/176
- Integration review: https://github.com/Subh10/SNARG-PQ/pull/175

## Review scope

Please challenge the implementation rather than endorse it. Priority areas:

1. Tenant isolation, RLS policy behavior, caller-controlled PostgreSQL settings, and every SECURITY DEFINER function and runtime grant.
2. Authentication and authorization boundaries for human approvals, service identities, and worker claims.
3. Dispatch idempotency, revocation/lease races, stale-worker completion, retries, and ambiguous external outcomes.
4. Payload canonicalization, SHA-256 digest binding, size limits, and adapter contract enforcement.
5. PQC inventory and algorithm classification accuracy, cryptographic test-vector coverage, and the distinction between experiments and production-supported cryptography.
6. Rust API safety, dependency supply-chain hygiene, fuzzing, error handling, and operational observability.

## Known high-priority issue

The current integration review has identified that parts of the PostgreSQL tenant model use the custom setting `aegis.tenant_id`. PostgreSQL custom settings can be set by a session; therefore, this setting alone is not a trusted authentication boundary. The current design must not be treated as sufficient tenant authentication. A principal-bound tenant identity design and negative cross-tenant spoofing tests are required before production use of this orchestration persistence layer.

The approval and worker functions also compare actor labels with `session_user`. This binds the supplied label to the database login, but a shared application login does not distinguish individual end users or workers. Deployments need a deliberately designed identity boundary and authorization policy.

## Reproducibility expectations

Every report should identify:

- Exact repository commit SHA and branch.
- PostgreSQL/Rust/toolchain and operating-system versions where relevant.
- Threat assumptions and required privileges.
- Reproduction commands, test fixture, or minimal proof of concept.
- Expected versus observed result and security impact.
- Suggested mitigation and retest evidence.

Use disposable databases, synthetic tenants, and synthetic credentials. Do not test against production systems or real customer data.

## Current implementation boundary

Green CI is engineering evidence, not independent assurance. The PostgreSQL schema is documented as experimental reference DDL and is not itself a production deployment. Provider HTTPS transport, secret-manager integration, production PKI, operational monitoring, backup/recovery, and live connector execution require separate implementation and deployment evidence. The durable dispatch/outbox contracts do not by themselves guarantee exactly-once external side effects.

Do not describe experimental hybrid-TLS results as production PKI validation or claim cryptographic certification without the relevant independent validation.

## Disclosure and coordination

- Public, non-sensitive findings may be filed as GitHub issues or PR reviews with reproducible detail.
- For sensitive vulnerabilities, use the repository's private GitHub security reporting channel rather than publishing exploit details.
- Please propose a bounded review scope and relevant experience in the public verification call.
- Reviewer names, logos, quotes, and endorsements will be published only with explicit permission.

We will track findings, fixes, and retests against exact commit SHAs. The purpose is to make claims falsifiable and evidence reproducible—not to collect unqualified endorsements.
