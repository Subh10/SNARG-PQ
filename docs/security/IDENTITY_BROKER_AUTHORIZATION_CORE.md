# Identity Broker Authorization Core

**Status:** implementation slice; not a deployable or production identity broker.
**Branch:** security/identity-broker-authorization-core
**Base:** security/jwks-failed-refresh-throttle

## Implemented in this slice

- OIDC verification can return an opaque `VerifiedOidcIdentity` value only after the existing RS256/JWKS verifier has validated the signature and issuer policy.
- The broker authorization core resolves the immutable issuer + subject tuple through the SNARG-PQ authority adapter.
- The resolved identity must be active and map to a human principal. Service and worker credentials are denied until their own cryptographic verifiers and policy are implemented.
- The authority adapter returns a narrow typed projection of the tenant/principal/membership/role snapshot.
- Authorization checks active tenant, principal and membership state, validity interval, membership version, role state/scope, and exact requested operation.
- Both OIDC time validation and membership validity use the broker process clock; callers cannot backdate authorization by supplying a timestamp.
- The requested operation must be selected by trusted server-side route/policy mapping, never copied from an untrusted client field.
- Missing identities, missing membership, malformed authority responses, and authority outages fail closed.
- Caller-supplied subject, actor kind, role, issuer, and provider group claims are not accepted as authorization inputs.

## Security boundary

The `IdentityAuthority` trait is an adapter contract, not a PostgreSQL implementation. A production adapter must use the restricted broker database role and the protected SECURITY DEFINER read functions from migration 0015. It must not read or trust caller-settable tenant GUCs. The adapter must also validate and strictly decode the database response; it may not turn missing fields into permissive defaults.

The current authorization core does **not** issue a signed database assertion. It does not yet implement:
- a production HTTP/gRPC broker endpoint or authenticated service-to-service transport;
- a concrete PostgreSQL authority adapter or actual broker LOGIN role deployment;
- a transaction-bound challenge client on a pinned database connection;
- a deterministic, cross-language assertion wire encoding and shared test vectors;
- KMS/HSM-backed signing, key rotation, revocation, or audit delivery;
- SPIFFE/SVID chain verification for service and worker identities;
- integration with all existing RLS and SECURITY DEFINER repository paths.

## Required next gates

1. Implement a concrete PostgreSQL authority adapter using a dedicated least-privilege broker LOGIN, with deployment grants and role-membership tests.
2. Add adversarial integration tests for tenant-A/tenant-B membership, inactive identity/tenant, expired membership, role-scope mismatch, operation denial, authority outage, and malformed database responses.
3. Approve deterministic assertion encoding and cross-language vectors before signing any challenge.
4. Implement KMS/HSM signer interface with no arbitrary-claims signing API, rotation and emergency revocation.
5. Bind assertion issuance to the one-time challenge and the same live PostgreSQL transaction/backend.
6. Complete shared-pool, PgBouncer, rollback, cancellation, replay and cross-tenant tests before changing existing RLS paths.
7. Obtain independent PostgreSQL/security review.

**Release status:** this is a library authorization core with mock-adapter tests. It is not a production broker, does not establish production tenant isolation, and must not be described as production-ready.
