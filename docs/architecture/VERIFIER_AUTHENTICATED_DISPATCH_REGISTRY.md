# Verifier-authenticated trust-profile registry

## Status

Experimental schema and integration contract only. This document does not claim that the PostgreSQL dispatch gate consumes this registry yet. The existing verifier-bound TLS acceptor remains a harness prototype, and external provider dispatch remains disabled.

## Security problem

A client-presented certificate chain is not authoritative evidence of the trust anchor selected by the server's certificate verifier. Clients commonly omit a root certificate, and the peer controls which intermediates it sends. Therefore the dispatch path must not discover its trusted issuer by searching fingerprints in the peer-presented chain.

## Required trust boundary

A future runtime API must accept an opaque `AuthenticatedWorkloadConnection` created only by a server-owned acceptor factory. The wrapper must bind, without a caller-supplied post-handshake override:

- the completed TLS connection and validated peer leaf;
- the exact immutable verifier profile ID and version;
- trusted tenant and environment context;
- the SHA-256 fingerprint of the trust anchor configured in that acceptor;
- the TLS version and negotiated key-exchange group.

The profile metadata must be captured from the same immutable configuration used to construct the actual Rustls verifier. A profile ID or fingerprint supplied independently by a request, worker, model, or caller is not authentication. If the server cannot prove that the wrapper was created by the acceptor that performed verification, the dispatch gate must fail closed.

## PostgreSQL registry

Migration `0006_workload_verifier_profiles.sql` adds:

- immutable profile identity by tenant, profile ID, and version;
- a configured trust-anchor fingerprint linked to the tenant/environment issuer registry;
- lifecycle state and validity window;
- tenant RLS and append-only profile audit events.

A profile version is immutable in identity and trust anchor. Rotation creates a new version; it must not rewrite the old version's root fingerprint. Revocation/disablement is an explicit state transition.

## Required dispatch transaction

Before the existing `leased -> dispatching` transition, a future implementation must, in one transaction and under the documented lock order:

1. Set transaction-local tenant context from trusted server-side routing.
2. Lock and validate the exact active verifier profile ID/version from the opaque connection wrapper, matching tenant, environment, configured trust-anchor fingerprint, and validity window.
3. Lock and validate the linked active issuer row and require its registered fingerprint to equal the profile's configured trust anchor. Do not compare against, or search, peer-presented chain fingerprints to select the anchor.
4. Validate the peer leaf SAN/fingerprint against the active workload and certificate records, including current validity and revocation state.
5. Revalidate agent, invocation binding, exact grant version/resource scope, and lease owner/fencing token.
6. Perform the conditional `leased -> dispatching` update and commit. No network/provider I/O occurs in this transaction.

All conflicting profile, issuer, certificate, binding, grant, and execution lifecycle writers must follow a reviewed lock order so revocation has deterministic precedence over dispatch.

## Acceptance tests still required

- Root omitted by client: handshake succeeds only when the server acceptor's configured root is trusted; DB authorization resolves using the acceptor-bound root fingerprint.
- Wrong root/profile, wrong profile version, wrong tenant, and wrong environment: fail closed.
- Disabled/revoked/expired profile or issuer: fail closed.
- Revoked/expired leaf certificate: fail closed on the next dispatch attempt.
- Missing client certificate or incomplete handshake: fail closed.
- No public API can attach or substitute profile metadata after the handshake.
- Concurrent profile/issuer/certificate revocation wins before the dispatch linearization point.
- Legacy raw-`ServerConnection` dispatch path cannot bypass the opaque wrapper for machine/workload principals.

## Explicit non-goals

This schema is not a CA, certificate issuer, SPIFFE/SPIRE deployment, OCSP/CRL implementation, production middleware, production gateway, provider dispatcher, independent cryptographic review, or certification. It does not establish production or classified readiness.
