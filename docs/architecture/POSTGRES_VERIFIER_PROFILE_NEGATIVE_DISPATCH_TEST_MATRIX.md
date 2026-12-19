# PostgreSQL Verifier-Profile Negative Dispatch Test Matrix

## Status and scope

This document defines the next experimental acceptance-test milestone for the opaque
server-owned TLS acceptor to PostgreSQL dispatch boundary. It is a test plan, not
evidence that the cases have been implemented or passed. The current implementation
and tests remain experimental; provider dispatch remains disabled.

## Common invariant

For every negative case below:

1. The TLS connection is created by a server-owned acceptor and is pinned to an
   immutable verifier profile identity and version.
2. The dispatch repository receives only the opaque authenticated connection and
   the claimed execution.
3. The repository returns a denial (currently `Ok(false)` for a missing or
   non-acceptable registry match).
4. The durable execution intent remains `leased`; it must never transition to
   `dispatching`.
5. No provider/network call or external side effect occurs.

Each case must use a fresh disposable tenant/fixture or otherwise prove isolation
between cases. Assertions must query persisted state under the correct tenant RLS
context, not rely only on the in-memory return value.

## Required PostgreSQL cases

| Case | Fixture mutation | Expected result |
|---|---|---|
| Missing exact profile | Remove the exact tenant/profile/version row while leaving a different version or profile absent | Deny; intent remains `leased` |
| Wrong tenant | Register the same profile ID/version and anchor only under another tenant; connection remains bound to original tenant | Deny; no cross-tenant row may satisfy lookup; intent remains `leased` |
| Wrong environment | Register a matching profile ID/version/anchor under a different environment only | Deny; no environment substitution; intent remains `leased` |
| Wrong trust anchor | Register the profile version against a different valid issuer/anchor while the accepted connection remains bound to the original configured anchor | Deny; peer-presented chain must not select or override the anchor; intent remains `leased` |
| Not-yet-valid profile | Exact row exists and is active, but `not_before` is in the future | Deny; intent remains `leased` |

## Test construction requirements

- Use the real PostgreSQL integration path and the migration set used by CI.
- Build test connections through the experimental acceptor/test-only connection
  constructor; do not expose a production constructor or caller-controlled profile
  selection.
- Keep the accepted connection's tenant, environment, profile ID, profile version,
  and configured trust-anchor fingerprint immutable throughout each test.
- Use a second issuer/trust-anchor fixture where needed to satisfy database foreign
  keys for wrong-anchor and wrong-environment cases.
- Ensure certificate and registration validity windows satisfy all migration
  constraints with a deliberate margin; avoid independently calculated equal
  `clock_timestamp()` boundaries.
- Assert both the denial result and persisted `status = 'leased'`.
- Add a positive control proving that the exact active, currently valid profile still
  permits the test-only database transition; do not dispatch to a provider.
- Preserve existing revoked-profile/replacement-version, expired-profile, and
  concurrent certificate-revocation regressions.

## Acceptance and evidence

The implementation PR must show:

- All five negative cases pass against PostgreSQL in CI.
- The positive control passes.
- The exact tested commit SHA has all required workflows green.
- Each denial is proven to leave the execution `leased`.
- No network/provider dispatch is introduced.
- The PR remains draft until code review and independent security review determine
  whether the broader architecture is ready for further evaluation.

## Explicit non-claims

Passing these tests would establish only bounded regression evidence for this
experimental PostgreSQL reference path. It would not establish production PKI,
production gateway deployment, certificate issuance/rotation operations, complete
tenant isolation under all workloads, provider-side fencing, independent
cryptographic review, certification, classified readiness, or procurement
eligibility.
