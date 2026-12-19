# Client authentication and identity test matrix

**Status:** Reference-profile test plan for PR #38. This is an acceptance plan, not a production PKI, OAuth/OIDC, authorization service, or cryptographic implementation.

## 1. Selected reference-profile defaults

- Internal service-to-service callers use TLS 1.3 mutual TLS (mTLS) by default.
- Public and third-party callers are not universally required to present client certificates. They use a separately specified standards-based client authentication mechanism, such as OAuth 2.0 / OpenID Connect where appropriate.
- Internal workload identity uses one exact DNS Subject Alternative Name (SAN) under the deployment-defined namespace, with the naming shape `<service>.<environment>.<workload-domain>`; no wildcard or Common Name fallback. Environment-scoped trust and authorization policy must also prevent cross-environment use. This is a provider-neutral reference convention, not a production PKI selection.\n- Every authenticated caller is mapped server-side to an application principal. Authorization is deny-by-default and evaluated for each operation and resource.
- The destination service always validates its own server identity using explicitly provisioned trust anchors and the expected service identity.
- Same-connection synchronous responses rely on the authenticated TLS channel plus application-level request/response binding. Detached signatures are reserved for responses that leave that channel.
- These defaults do not select a PKI vendor, token issuer, trust root, signature algorithm, or production deployment.

## 2. Identity classes and expected behavior

| Client class | TLS client certificate | Application authentication | Required identity mapping |
|---|---|---|---|
| Internal workload | Required (mTLS) | May be supplemented by workload token where service policy requires | Validated certificate identity maps to a workload principal; authorization is separate |
| Public application / user client | Not universally required | OAuth 2.0 / OIDC or another explicitly profiled mechanism | Validated issuer, audience, expiry and claims map to a user/application principal |
| Third-party partner | Per-partner profile; default is no universal mTLS mandate | Partner-specific token or credential profile; mTLS may be added when operationally supported | Partner identity and tenant are bound server-side; no caller-controlled identity headers |
| Unauthenticated / unknown client | Not accepted for protected operations | No valid credential | Deny |

## 3. TLS and internal mTLS test matrix

| ID | Scenario | Expected result | Harness status |
|---|---|---|---|
| TLS-ID-01 | Trusted destination certificate with exact expected service identity | Handshake succeeds | Existing positive harness coverage; current-head rerun required |
| TLS-ID-02 | Wrong destination DNS SAN / URI identity | Handshake fails | HAProxy negative test previously passed; rerun on current head |
| TLS-ID-03 | Unknown destination issuer or untrusted root | Handshake fails | Implemented in `tests/mtls.rs`; covered by the current-head TLS experiment workflow |
| TLS-ID-04 | Expired destination certificate | Handshake fails | Existing negative test reported in historical run; current-head rerun required |
| MTLS-01 | Internal workload with trusted client certificate and authorized identity | Handshake succeeds; application principal is derived from validated identity | Existing mTLS harness coverage; current-head rerun required |
| MTLS-02 | No client certificate where mTLS is required | Handshake fails | Implemented in `tests/mtls.rs`; current-head workflow runs the mTLS suite |
| MTLS-03 | Client certificate from unknown issuer | Handshake fails | Implemented in `tests/mtls.rs`; current-head workflow runs the mTLS suite |
| MTLS-04 | Expired client certificate | Handshake fails | Implemented in `tests/mtls.rs`; current-head workflow runs the mTLS suite |
| MTLS-05 | Validated certificate with unregistered, wildcard, ambiguous, noncanonical, or wrong-environment DNS SAN | Identity mapping denies; TLS chain validation remains a separate prerequisite | Test-only mapper and five positive/negative unit cases added in `src/app_security.rs`; current-head CI evidence pending |
| MTLS-06 | Certificate valid but principal lacks permission for operation/resource | Authentication may succeed; authorization denies | Application-policy test required; TLS success must not imply authorization |
| MTLS-07 | Spoofed identity in forwarded header or request body | Ignored/rejected; validated TLS identity remains authoritative | Add application-layer test |
| MTLS-08 | Trust-set rotation with old/new overlap | Both accepted only during configured overlap | Snapshot trust-set coverage exists in `tests/mtls.rs`; live bundle reload/propagation remains open |
| MTLS-09 | Retired or emergency-disabled client identity | Rejected after disablement takes effect | Snapshot emergency-removal coverage exists in `tests/mtls.rs`; runtime disablement and propagation bounds remain open |
| MTLS-10 | Tampered, rolled-back, stale or wrong-environment trust bundle | Rejected; no silent trust expansion | Add trust-bundle integrity/rollback tests |

## 4. Public and partner client authentication tests

These tests belong in the eventual API authentication/policy integration suite, not in the TLS handshake harness unless a concrete API authentication component is added.

| ID | Scenario | Expected result |
|---|---|---|
| API-AUTH-01 | Valid token from configured issuer, correct audience, unexpired, required scope | Authentication succeeds and maps to intended principal |
| API-AUTH-02 | Missing, malformed, expired, or not-yet-valid token | Deny |
| API-AUTH-03 | Wrong issuer or audience | Deny |
| API-AUTH-04 | Insufficient scope/claim for operation | Authentication may succeed; authorization denies |
| API-AUTH-05 | Token subject or tenant conflicts with server-side account mapping | Deny; never trust caller-supplied tenant/principal headers |
| API-AUTH-06 | Unknown signing key or invalid token signature | Deny; key discovery must follow configured issuer trust policy |
| API-AUTH-07 | Partner configured for additional mTLS presents no/invalid client certificate | Deny for that partner profile |
| API-AUTH-08 | Public client without a certificate but with valid configured token | Accept only if that client class policy permits token-only authentication |

Do not implement a home-grown token format, JWT parser, key-discovery trust shortcut, or custom authentication scheme.

## 5. Response authentication and binding

| ID | Scenario | Expected result |
|---|---|---|
| RESP-01 | Synchronous response received on original authenticated TLS connection and bound to request ID, request digest, principal, tenant and operation | Accept only if every binding matches |
| RESP-02 | Response body/result digest or status altered | Reject |
| RESP-03 | Response for a different request, principal, tenant, or operation | Reject |
| RESP-04 | Duplicate/replayed response ID | Reject or return idempotent prior result according to explicitly defined state |
| RESP-05 | Response persisted, queued, forwarded or verified outside original TLS connection | Require a separately reviewed detached-signature profile before acceptance |
| RESP-06 | Detached response signature has invalid signature, wrong issuer/audience, expired validity, wrong key usage or mismatched request/result digest | Reject |
| RESP-07 | Key rotation and historical verification for detached responses | Verify under explicit versioned trust policy; reject unknown or revoked keys according to policy |

No detached response signer/verifier should be implemented until an actual out-of-channel response use case and independently reviewed format/algorithm profile exist. COSE_Sign1 is the first format candidate to evaluate; JWS remains a comparator, not a selection.

## 6. Execution order and evidence rules

1. Re-run all existing TLS, mTLS, destination-identity, downgrade and resumption tests on the current PR #38 head. Record exact workflow run and commit.
2. The current harness already contains negative tests for an untrusted destination issuer, missing/untrusted/expired client certificates, trust-set overlap/retirement, and emergency removal. MTLS-05 now has a test-only application mapper for exactly one previously validated DNS SAN, with positive mapping and rejection cases for unknown, wrong-environment, wildcard/noncanonical, and missing/ambiguous identities. It does not parse certificates or replace TLS chain validation.
3. Keep token issuer, OAuth/OIDC validation, tenant mapping and application authorization as explicitly separate API integration gates; do not simulate them as TLS guarantees.
4. Add trust-bundle tamper/rollback and lifecycle tests only when the bundle format and reload contract are specified.
5. Keep detached-signature tests as a future gate unless the product confirms an out-of-channel response consumer.
6. Record test outcomes as PASS only with current-head workflow evidence. Distinguish unit/harness tests from deployed integration tests.

## 7. Non-goals and production gates

The harness includes a test-only mapping model for the selected exact DNS-SAN reference profile, but it does not implement certificate parsing, production identity enrollment, or deployed authorization. This matrix does not prove production PKI enrollment, certificate custody, revocation propagation, token issuer configuration, API authorization correctness, durable idempotency, detached response authentication, gateway compatibility, or cryptographic protocol security. Production use still requires deployment-specific configuration, operational SLOs, negative integration tests, and independent cryptographic/protocol review.
