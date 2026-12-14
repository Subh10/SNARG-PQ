# Verifier Profile Selection and Rotation Hardening

## Status

Design proposal for the experimental AEGIS-PQ workload identity and dispatch path. This document is not production approval, PKI deployment evidence, or an independent security assessment.

## Problem statement

The authenticated workload connection carries an immutable server-created verifier-profile identity and version. Dispatch must authorize that exact profile, not silently select a newer profile, infer a profile from a client-presented chain, or fall back to another tenant or environment when a lookup fails.

A profile ID without its version is insufficient. A profile version without its tenant and environment is also insufficient. The server-side acceptor configuration that completed the TLS handshake is the source of the profile binding.

## Required selection contract

1. The acceptor is constructed from trusted server configuration and an immutable tuple: tenant, environment, profile ID, profile version, configured trust-anchor fingerprint, and TLS verification policy.
2. The acceptor creates the opaque authenticated connection only after a completed TLS 1.3 handshake with mandatory client-certificate verification and the configured approved hybrid group.
3. The connection retains the exact immutable profile tuple used by that acceptor. Callers cannot construct or mutate the tuple.
4. Dispatch resolves that exact tuple in the tenant-scoped durable verifier-profile registry. It must not query “latest active version”, choose a profile from the peer chain, or substitute a replacement version.
5. The selected profile, issuer, workload identity, and certificate must all be active and within their validity windows at the dispatch transaction's authorization point.
6. Missing, revoked, expired, not-yet-valid, mismatched, or ambiguous profile records fail closed. The execution remains leased and must not transition to dispatching.
7. Tenant and environment are trusted server-side routing context bound by the acceptor. They are not accepted from request bodies, model output, worker messages, or caller-supplied dispatch parameters.
8. Profile lookup and the leased-to-dispatching transition remain within the same tenant-scoped transaction and established lock order. No provider or network I/O occurs inside that transaction.

## Rotation contract

- A replacement profile uses a new immutable version and is provisioned from trusted server configuration.
- A connection authenticated under version N remains bound to N. Version N+1 never retroactively rebinds an existing connection.
- Revoking N blocks new dispatches using connections bound to N, even when N+1 is active.
- During an explicitly configured overlap, new connections may be created by either independently configured acceptor version only while that exact profile version is active. Overlap must not mean automatic fallback.
- Ending overlap requires disabling/revoking the old acceptor/profile and rejecting new handshakes on it. Existing connections are still rechecked against current profile status at dispatch.
- Profile selection and trust-anchor changes are audited. No implicit trust-anchor replacement is permitted.

## Required negative and concurrency tests

1. Exact version selection: two active versions exist; a connection bound to version N resolves only N.
2. No latest-version fallback: N is revoked and N+1 is active; an N-bound connection is denied and its execution remains leased.
3. Missing profile: no exact registry row exists; dispatch is denied.
4. Wrong tenant: same profile ID/version exists in another tenant; it cannot satisfy the lookup.
5. Wrong environment: a staging profile cannot authorize a production connection, or vice versa.
6. Wrong anchor: configured anchor fingerprint differs from the registry row; dispatch is denied even if the peer-presented chain contains a matching certificate.
7. Expiry and not-before: exact profile outside its validity window is denied.
8. Rotation overlap: independently created N and N+1 connections select their own exact versions while both are active; revoking N blocks only N-bound dispatches.
9. Revocation race: concurrent profile revocation linearizes before dispatch authorization and prevents leased-to-dispatching.
10. No side effects on denial: the execution remains leased, no provider attempt is recorded, and no external request is sent.

Tests must assert both the boolean authorization result and the durable execution state. Where concurrency is claimed, tests must establish the relevant database lock/wait ordering rather than rely on sleeps.

## Operational and assurance boundaries

This design does not establish production CA issuance, certificate renewal, revocation distribution, a deployed gateway, high availability, provider dispatch safety, independent crypto review, FIPS validation, classified readiness, or defence procurement eligibility. These remain separate evidence gates.

The experimental implementation must remain disabled for external provider dispatch until the acceptor/profile binding, durable lookup, concurrency semantics, gateway topology, PKI lifecycle, and provider reconciliation boundaries have been reviewed and evidenced together.
