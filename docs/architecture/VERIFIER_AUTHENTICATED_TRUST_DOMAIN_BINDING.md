# Verifier-Authenticated Trust-Domain Binding

**Status:** Design proposal; not implementation or production approval.  
**Scope:** Close the trust-anchor evidence gap in the atomic workload identity dispatch gate introduced by PR #56.

## 1. Problem statement

The current experimental dispatch gate extracts the peer-presented certificate list from a completed rustls ServerConnection and requires a registered issuer fingerprint to occur in that list. This is not a sound general trust-anchor lookup:

- the peer controls which intermediates it sends;
- a valid peer commonly omits the root trust anchor;
- the peer-presented chain is not proof of which trust anchor the configured verifier accepted;
- a matching certificate fingerprint in the presented list does not independently establish that the certificate was the verifier-selected trust anchor.

The existing self-signed lab test does not resolve these issues. The current behavior must remain fail-closed and must not be promoted as a production trust decision.

## 2. Design decision

Use **server-owned verifier-profile identity** as the trust-domain evidence, rather than inferring a trust anchor from peer-presented certificates.

A verifier profile is an immutable, versioned server-side configuration that binds together:

- a unique verifier-profile ID;
- exactly one trust-anchor certificate fingerprint for this initial implementation;
- tenant and environment scope;
- the rustls client-certificate verification policy and required TLS profile;
- the configured trust-anchor material and policy version.

The initial profile deliberately has **one trust anchor per verifier instance**. If a deployment needs multiple roots, it configures multiple profiles/acceptors and routes the connection to exactly one profile using trusted server-side routing. Do not use a peer-supplied tenant, issuer, trust-domain, or profile ID to select the verifier.

This gives the application a trustworthy statement of the configured trust domain that authenticated the connection, without requiring the client to send the root certificate. It does not claim to expose an internal WebPKI “selected root” value that rustls does not provide.

## 3. Connection-bound evidence

Introduce an opaque AuthenticatedWorkloadConnection (name illustrative) with private fields:

- completed ServerConnection;
- trusted tenant context;
- trusted environment;
- verifier-profile ID and version;
- configured trust-anchor fingerprint;
- authenticated peer leaf certificate and its fingerprint;
- canonical workload DNS SAN.

Only a server-owned acceptor/factory may construct this wrapper. The factory must create the rustls ServerConnection from the exact verifier profile and bind the same profile metadata to the wrapper. Do not expose a public constructor, deserializer, request DTO, or setter for these fields.

The dispatch API must accept this opaque wrapper rather than a bare ServerConnection plus caller-provided environment. The wrapper is valid only after the TLS handshake completes and mandatory client-certificate verification succeeds. It must reject incomplete handshakes, absent peer certificates, TLS versions other than TLS 1.3, and negotiated groups outside the approved profile.

A profile identifier by itself is not authentication. Its authority comes from the private construction path that binds it to the connection created with that exact verifier configuration. If the acceptor/factory cannot enforce this invariant, this design is not implemented and dispatch stays disabled.

## 4. Registry mapping and atomic authorization

Within the existing tenant-scoped PostgreSQL transaction, in a consistent lock order:

1. Verify wrapper tenant/environment/profile version against trusted server-side routing and active verifier-profile registry state.
2. Resolve the configured trust-anchor fingerprint to the tenant-scoped active issuer/trust-anchor row. Do not search peer_certificates() for this value.
3. Revalidate workload identity and leaf certificate registration using the leaf fingerprint and canonical DNS SAN from the authenticated connection.
4. Revalidate issuer/profile status and validity, workload status, certificate status and validity, service-principal binding, agent, grant version/resource scope, and execution lease/fencing token.
5. Perform the conditional leased-to-dispatching transition in the same transaction.
6. Perform no provider/network I/O inside this transaction.

Issuer/profile revocation and certificate/workload revocation must lock rows consistently with dispatch. A revocation that commits before the dispatch transaction obtains the relevant lock must cause dispatch denial. A dispatch transaction that already holds the relevant shared locks may complete its state transition before the revocation commits; this ordering must be explicit and tested.

No positive authorization cache may bypass per-request registry status checks.

## 5. Rotation and multiple roots

For trust-anchor rotation, register a new immutable verifier-profile version and trust anchor. Deploy the new profile, verify it, then move trusted routing to it. During a bounded overlap, both profiles may be accepted only if each connection is unambiguously bound to the profile that created its verifier. Retire and revoke the old profile after the overlap. Never mutate a profile's trust-anchor fingerprint in place.

For a multi-root trust domain, the first version should use one acceptor/profile per root. A future multi-root verifier that can cryptographically report the actual selected path/anchor may replace this restriction only after API and security review. Do not approximate that capability by scanning peer-presented certificates.

## 6. Required implementation and test gates

### Positive integration tests

- Real CA hierarchy: root CA, intermediate CA, and workload leaf.
- Client sends leaf plus required intermediate but omits root.
- Server accepts the chain using the configured root trust anchor.
- The resulting opaque connection context carries the configured root/profile identity and maps to the correct tenant-scoped registry record.
- Dispatch succeeds only when all workload, certificate, binding, grant, and lease checks are active.

### Negative integration tests

- Wrong root / wrong verifier profile.
- Wrong intermediate or untrusted chain.
- Same leaf presented to another tenant.
- Cross-environment profile substitution.
- Revoked or expired verifier profile/trust anchor.
- Revoked intermediate/issuer registration.
- Revoked, expired, or replaced leaf certificate.
- Certificate rotation during overlap and after old-profile retirement.
- Incomplete handshake and missing client certificate.
- Attempt to construct or deserialize trusted connection evidence outside the acceptor module.
- A connection created with profile A must never be wrapped with profile B.
- Concurrent profile/issuer/certificate revocation versus dispatch, with deterministic lock-order assertions.

The tests must exercise the actual rustls verifier and acceptor construction path, not a mocked “verified” boolean or hand-built profile ID.

## 7. Security boundaries and non-goals

- This design does not select a CA, PKI, issuer automation system, SPIFFE/SPIRE deployment, or production trust-root operating model.
- It does not prove that production gateway topology preserves end-to-end mTLS.
- It does not implement certificate issuance, private-key protection, renewal, revocation distribution, or emergency compromise response.
- It does not authorize external provider dispatch or solve stale-worker provider-side fencing.
- It does not establish independent cryptographic review, certification, classified readiness, or procurement eligibility.

## 8. Acceptance criteria

This milestone is complete only when:

- the public dispatch API cannot accept an unbound raw TLS connection plus caller-supplied trust metadata;
- only the trusted acceptor can construct connection-bound verifier evidence;
- the configured verifier profile is cryptographically the one used for the completed handshake;
- root-omission CA-chain integration tests pass;
- wrong-profile, cross-tenant, revocation, rotation, and concurrency negative tests pass;
- exact-head CI evidence is recorded;
- the remaining gateway, PKI lifecycle, provider, and independent-review gates remain separately tracked.

Until then, retain fail-closed behavior. This document is a proposed design contract, not evidence that the contract has been implemented.
