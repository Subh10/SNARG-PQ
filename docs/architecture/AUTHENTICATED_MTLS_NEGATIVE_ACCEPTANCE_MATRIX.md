# Authenticated mTLS Negative Acceptance Matrix

Status: test specification; implementation and execution are pending.

This matrix defines the next acceptance gate for the experimental workload identity path. It is not evidence that the cases have been implemented or passed.

## Test fixture requirements

Use a real rustls client/server handshake for every handshake case. The server must require client authentication and use the exact verifier profile, environment, and trust anchor pinned by the server-owned acceptor. Obtain the peer leaf DER only from the successfully completed server-side rustls connection. Do not construct an authenticated connection through test-only metadata setters for these cases.

For each dispatch case, create a fresh tenant-scoped PostgreSQL fixture containing an active verifier profile and issuer, active workload identity and registered leaf fingerprint, active service agent, invocation binding, least-privilege grant, pending execution intent, and live lease with owner and fencing token.

The test harness must inspect persisted execution state after every attempt. A denied attempt must leave the intent in `leased`; only the fully authorized positive control may transition it to `dispatching`. The gate must not make provider/network calls.

## Handshake and certificate rejection cases

| Case | Fixture mutation | Expected result |
|---|---|---|
| Untrusted CA | Client leaf chains to a CA absent from the pinned trust store | TLS handshake fails; no authenticated workload connection; no dispatch |
| Expired leaf | Client leaf is expired at handshake time | TLS handshake fails; no dispatch |
| Not-yet-valid leaf | Client leaf validity begins in the future | TLS handshake fails; no dispatch |
| No SAN | Trusted client leaf has no subjectAltName | Identity extraction fails closed; no dispatch |
| URI-only SAN | Trusted client leaf contains only a URI SAN | Identity extraction fails closed; no dispatch |
| Mixed SAN | DNS SAN plus URI/IP/email or another GeneralName | Identity extraction fails closed; no dispatch |
| Multiple DNS SANs | Trusted client leaf has more than one DNS SAN | Identity extraction fails closed; no dispatch |
| Multiple SAN extensions | Certificate has duplicate SAN extensions | Certificate parsing/identity extraction fails closed; no dispatch |
| Malformed SAN/DNS | Malformed DER or non-canonical DNS identity | Identity extraction fails closed; no dispatch |
| Unknown workload | Valid trusted leaf has canonical DNS SAN and fingerprint not registered for this tenant | Database dispatch gate denies; intent remains leased |
| Revoked certificate | Registered leaf certificate is revoked before dispatch authorization | Database dispatch gate denies; intent remains leased |
| Revoked issuer | Exact issuer is disabled/revoked before dispatch authorization | Database dispatch gate denies; intent remains leased |
| Wrong environment | Connection is pinned to a different environment from the registered workload/intent | Database dispatch gate denies; intent remains leased |
| Cross-tenant profile | Connection pinned tenant/profile does not match execution tenant | Database dispatch gate denies; intent remains leased |
| Wrong trust anchor | Connection uses a verifier profile pinned to another trust anchor | Handshake or exact-profile lookup denies; intent remains leased |
| Revoked verifier profile | Exact profile is disabled/revoked before dispatch authorization | Database dispatch gate denies; intent remains leased |
| Stale lease | Lease expired or fencing token/owner is stale | Database dispatch gate denies; intent remains leased or follows existing recovery semantics |

## Positive control

A real TLS 1.3 handshake must negotiate the required hybrid group and mandatory mTLS under the acceptor's pinned trust configuration. The actual peer leaf DER must map to exactly one canonical DNS SAN and its fingerprint must match the active tenant/environment/issuer/profile/workload/certificate records. The service subject must match the invocation binding, and the agent, grant, resource scope, lease owner, fencing token, and lease expiry must all be current.

Expected result: exactly one durable `leased -> dispatching` transition. No provider request is sent.

## Concurrency and revocation race

Hold a transaction that revokes the registered certificate, issuer, or verifier profile while the dispatch gate attempts authorization. Verify that row locks and the documented lock order cause the gate to observe the committed revocation and deny dispatch. Repeat for workload identity, invocation binding, and grant revocation where the lifecycle API supports those mutations.

## Evidence required before claiming acceptance

- Exact commit SHA and CI run IDs.
- Test output proving each negative case failed at the intended layer (TLS verification, identity extraction, or database authorization), not due to unrelated setup errors.
- Persisted status assertion for every case.
- Positive-control evidence from a real handshake.
- Confirmation that no provider/network dispatch occurred.
- Clear distinction between test-only lab evidence and production PKI/operational assurance.

## Explicit non-claims

Passing this matrix would demonstrate only the tested experimental implementation and fixtures. It would not establish production PKI deployment, revocation freshness guarantees outside the test setup, independent cryptographic review, FIPS validation, defence certification, or production readiness.