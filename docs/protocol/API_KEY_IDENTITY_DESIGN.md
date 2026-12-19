# API profile: identity and recipient-key distribution design

**Status:** design-stage decision record, stacked on the API communication profile. This document does not define a handshake, signature construction, key-package wire format, or production trust infrastructure.

## 1. Problem statement

The API profile requires a client to encrypt a request to the intended destination application service, while gateways and other intermediaries remain unable to read the protected payload. The client therefore needs an authentic binding between:

- The logical service identity it intends to call.
- The service's recipient ML-KEM public key.
- The key's permitted algorithm, purpose, environment, and validity period.

ML-KEM encapsulation does not authenticate a public key or its owner. Encrypting to a substituted key can produce a perfectly valid ciphertext for the wrong recipient. Recipient-key authenticity is therefore a protocol prerequisite, not an optional enhancement.

## 2. Separate the security concepts

The implementation and documentation must keep these concepts distinct:

1. **Service identity:** which application service the client intends to reach.
2. **Key authenticity:** why the client should believe a particular ML-KEM public key belongs to that service.
3. **Client authentication:** how the service identifies the calling user, agent, or workload.
4. **Authorization:** whether that authenticated caller may perform the requested operation.
5. **Transport authentication:** which network peer the TLS connection authenticated.

A successful TLS connection, a valid OAuth token, and a successful KEM encapsulation each answer different questions. None should be silently treated as proof of all the others.

## 3. Recommended candidate: authenticated service key directory

The preferred design candidate is a service key directory or service-published key package authenticated by an established trust anchor.

A key record should, at minimum, be bound to:

- Canonical service identity and environment (production, staging, development).
- Tenant or deployment scope where applicable.
- Key identifier and key version.
- Exact ML-KEM parameter set and public-key bytes.
- Allowed purpose (recipient key for this API profile only).
- Not-before and expiry times.
- Issuance authority and signature algorithm identifier.
- Rotation predecessor/successor metadata where supported.
- Revocation/status lookup information.

The authenticated statement must cover every security-relevant field using an unambiguous, canonical encoding. Unknown algorithms, unsupported versions, invalid signatures, expired records, and identity mismatches must fail closed.

This is a candidate architecture, not a finalized schema or signature protocol.

## 4. Trust-anchor options to evaluate

### Option A — Existing PKI / certificate-backed service identity

Use an established PKI identity to authenticate the service and a defined, reviewable mechanism to bind the ML-KEM recipient key to that identity. A TLS certificate by itself does not automatically authenticate an unrelated application-layer KEM key unless the binding is explicitly specified and validated.

Advantages:
- Reuses operational identity, issuance, expiry, and revocation infrastructure.
- Fits common service discovery and deployment models.

Risks and open work:
- Existing certificates may use classical signatures and therefore may not provide post-quantum authenticity against a future quantum adversary.
- Certificate extensions or separate signed key statements require precise profile and ecosystem support.
- Revocation and key rollover behavior must be defined for cached client records.

### Option B — Signed service key directory

A directory publishes service identity and recipient-key records signed by an authority trusted by clients. The authority and signing-key lifecycle are explicit and independently auditable.

Advantages:
- Decouples application-layer recipient keys from TLS termination.
- Supports key rotation, caching, and multiple service keys.

Risks and open work:
- Directory compromise, stale caches, split views, rollback, and revocation propagation.
- Signing-key algorithm, trust bootstrap, transparency, and availability.
- The directory must not become an unauthenticated source of truth.

### Option C — Out-of-band pinned keys

Clients receive recipient keys or key fingerprints through a separately authenticated provisioning channel.

Advantages:
- Small trust surface for tightly managed deployments.
- Avoids a live directory dependency.

Risks and open work:
- Operationally difficult at scale.
- Rotation, revocation, fleet consistency, and recovery are challenging.
- A pinning mechanism must define safe update and rollback behavior.

## 5. Post-quantum authenticity is a separate decision

ML-KEM protects the confidentiality of key establishment only when the recipient public key is authentic. It does not provide signatures or identity authentication.

If the intended threat model includes a future adversary capable of breaking classical public-key signatures, a classical certificate or directory signature may not provide durable authenticity for the application-layer key binding. The protocol review must therefore decide whether to require:

- A post-quantum signature scheme for key-package authentication;
- A reviewed hybrid classical + post-quantum authentication construction; or
- A narrower threat model with an explicit migration plan.

ML-DSA (FIPS 204) is a candidate for evaluation, not an automatic selection. Any hybrid construction, certificate profile, signature encoding, or trust transition requires standards and independent cryptographic review. Do not invent a bespoke signature-combination rule.

## 6. Client identity and authorization

Client identity should initially reuse an established application identity system rather than inventing a new credential format. Candidate mechanisms include OAuth 2.0 / OpenID Connect workload or user tokens, and mutual TLS where appropriate.

The API service must:
- Validate issuer, audience, expiry, scopes/claims, and token binding requirements.
- Map the authenticated principal to authorization policy.
- Bind the authenticated principal and relevant authorization context to the protected request semantics where the future protocol requires it.
- Avoid treating possession of a recipient KEM key as client authentication.
- Avoid placing bearer credentials inside a payload unless the credential's exposure and replay properties have been reviewed.

The choice between OAuth/OIDC, mTLS, or a combination depends on the deployment and is not selected by this document.

## 7. Rotation, revocation, and caching requirements

A future profile must define:
- Key activation and overlap windows.
- Maximum cache lifetime and clock-skew policy.
- Revocation distribution and fail-closed behavior.
- Emergency key compromise response.
- Behavior for requests already encrypted to a retired key.
- Rollback prevention for key versions and trust metadata.
- Multi-region consistency and directory outage behavior.
- Auditable issuance, rotation, and revocation events without logging private material.

Clients must not silently fall back to an older key or weaker algorithm after an authentication or validation failure.

## 8. Threats and required negative tests

The design and implementation review must cover:
- Substituted recipient key for the same service name.
- Correct key attached to the wrong service, tenant, or environment.
- Expired, revoked, malformed, or unsupported key record.
- Signature corruption and unknown signature algorithm.
- Stale cache, rollback, and directory split-view scenarios.
- Key rotation while clients have cached old records.
- Directory or signing-authority compromise and recovery.
- Confusion between TLS identity, client identity, and recipient-key identity.
- Downgrade to classical-only authentication where policy requires PQ authentication.

Tests must verify fail-closed behavior and ensure no application action is performed on an unauthenticated or misbound request.

## 9. Current recommendation and decision gates

**Recommendation:** evaluate Option B (an authenticated service key directory) as the scalable default, with Option C (out-of-band pinning) as a constrained deployment option. Reuse established PKI and workload identity for trust bootstrap where possible. Evaluate ML-DSA and hybrid authentication for durable post-quantum authenticity, but do not select or implement a custom composition yet.

Before implementation, obtain:
1. A concrete service identity and trust-bootstrap model.
2. A decision on the PQ threat horizon for key-package authenticity.
3. A reviewed signature/certificate/key-package profile.
4. Rotation, revocation, caching, rollback, and recovery semantics.
5. Independent cryptographic review and at least two interoperable implementations.

## 10. Non-goals and status

This is not a finished key directory, certificate profile, identity protocol, handshake, or API wire format. It adds no cryptographic code and makes no production-readiness, FIPS validation, certification, or independent-audit claim. The current ML-KEM → HKDF → AES-256-GCM-SIV code remains experimental primitive work.
