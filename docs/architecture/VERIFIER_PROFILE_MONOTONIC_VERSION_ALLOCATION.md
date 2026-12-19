# Monotonic Verifier-Profile Version Allocation

## Status

Design proposal for the experimental PostgreSQL reference implementation. This document does not authorize production PKI use, provider dispatch, or security certification.

## Problem

The verifier-profile primary key on `(tenant_id, profile_id, profile_version)` prevents duplicate keys, and migration 0007 makes the version immutable after insertion. These controls do not prove that a new version is greater than every version previously allocated. Deleting a profile row could also make an old number appear available unless allocation history is recorded independently.

Required invariant: for each `(tenant_id, profile_id)`, each version is allocated at most once, and each new allocation is strictly greater than every version previously allocated. Gaps are permitted; reuse is not.

## Proposed design

Use a durable allocation ledger separate from lifecycle rows:

- `workload_verifier_profile_counters`: one row per tenant/profile, storing the highest version ever reserved.
- `workload_verifier_profile_version_reservations`: append-only reservations keyed by tenant/profile/version, with a unique reservation ID, actor, reason, configuration digest, and timestamp.
- Commit a reservation before beginning profile registration. If registration rolls back or the process crashes, the committed reservation remains burned.
- The caller never chooses a version. The server-side allocator accepts verified tenant context and profile ID, serializes on the counter row, increments it, records the reservation, and commits. The first-row race must be handled with a unique key and conflict-safe insert/update.
- Registration accepts only a server-created reservation handle. In one transaction it sets transaction-local tenant context, locks the reservation `FOR UPDATE`, validates tenant/profile/version/state/actor/configuration digest, inserts the immutable profile, marks the reservation consumed, appends audit evidence, and commits.
- A reservation is consumed once only. It cannot be edited, transferred, or deleted. A failed registration may be retried only with the same reservation and exact configuration digest, or permanently abandoned. It is never returned to the counter.

The reservation should bind to a versioned canonical digest of immutable verifier configuration: tenant, profile ID, issuer ID, environment, trust-anchor SHA-256, validity interval, and profile-format version. No secrets or private key material. Registration must independently verify the digest from validated server-side inputs.

## Concurrency and failure semantics

- Concurrent allocations for the same tenant/profile serialize and return distinct increasing versions.
- Different tenant/profile pairs remain isolated.
- A crash after reservation commit burns the number. Recovery may continue only with the original reservation handle and exact configuration; a new allocation receives a higher number.
- Duplicate, stale, forged, cross-tenant, wrong-profile, or wrong-digest handles fail closed.
- Counter and reservation tables use forced tenant RLS and tenant-inclusive foreign keys. Audit is append-only.
- Runtime roles must not own or bypass RLS tables and must not be able to truncate tables, disable triggers, directly mutate counters/reservations, or insert profiles without a reservation. Migration/owner roles remain separate.
- No network I/O occurs while allocation locks are held. Lock ordering and transaction timeouts are explicit.

Profile `profile_version` identifies immutable verifier configuration. Existing `row_version` continues to track permitted lifecycle updates; the two counters are not interchangeable.

## Required PostgreSQL acceptance tests

1. First allocation returns version 1 for a new tenant/profile.
2. Sequential allocations are strictly increasing.
3. Concurrent allocations for one tenant/profile return unique increasing reservations.
4. Concurrent allocations for different tenants remain isolated.
5. Cross-tenant lookup/consumption is denied by RLS.
6. Wrong tenant, profile ID, configuration digest, and forged handle are rejected.
7. A reservation cannot be consumed twice.
8. Rolled-back registration leaves the committed reservation burned.
9. Crash after reservation commit leaves a recoverable or permanently abandonable reservation; next allocation is higher.
10. Profile deletion cannot free/reuse a version; runtime role cannot delete reservation history or truncate allocator tables.
11. Counter decrement, reservation UPDATE/DELETE, duplicate reservation, and direct profile insertion without reservation are rejected.
12. Migration backfills counters to each tenant/profile's maximum historical version and records migration-origin reservations; inconsistent history causes migration failure.
13. Concurrent registration/lifecycle operations have bounded lock waits and no deadlocks.

## Migration and rollout

Audit existing rows first. Backfill counters and historical reservations in a controlled migration. Revoke direct runtime INSERT on the profile table; expose only the registration repository. Deny runtime DELETE and add database-level protection against deleting profile rows. Update fixtures to use the allocator. Do not retain a compatibility path that accepts caller-selected versions.

Migration must fail closed on inconsistent history rather than silently repair it. Recovery and operator reconciliation must be explicit and audited.

## Out of scope

This proposal does not select a CA, SPIFFE implementation, OCSP/CRL strategy, production trust-root distribution, or certificate issuance service. It does not enable provider/network dispatch and is not evidence of production deployment, independent cryptographic review, FIPS validation, or defence procurement readiness.
