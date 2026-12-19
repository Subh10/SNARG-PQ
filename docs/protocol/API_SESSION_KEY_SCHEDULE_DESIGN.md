# API profile: session establishment and key-schedule requirements

**Status:** design-stage requirements and candidate flow. This document does not define a finalized handshake, transcript encoding, key schedule, key-confirmation construction, or wire format. Those choices require independent cryptographic review.

## 1. Purpose and scope

This document specifies the security properties required when an API client establishes a protected application-layer session with a destination service. It builds on the API communication profile and recipient-key identity design.

Initial scope:
- One client and one destination application service.
- Synchronous request/response API traffic.
- Application payload confidentiality across TLS-terminating intermediaries.
- TLS 1.3 remains mandatory for transport protection.
- No asynchronous queue delivery, group sessions, streaming, or offline messaging in the first profile.

The session protocol must not be implemented by simply composing the current primitive APIs without a reviewed handshake specification.

## 2. Preconditions

Before session establishment:
1. The client has selected a canonical destination service identity and environment.
2. The client has obtained and validated an authenticated recipient ML-KEM public-key record for that exact service, purpose, and environment.
3. The client has validated key status, validity period, version, and anti-rollback policy.
4. The client and service have an established client-authentication and authorization mechanism appropriate to the API.
5. Both endpoints have negotiated an explicitly supported protocol version and algorithm suite without silent downgrade.

The authenticated key record and its trust bootstrap are governed by the identity/key-distribution design. An unauthenticated key lookup is not an acceptable precondition.

## 3. Candidate high-level flow

The following is a conceptual message sequence, not a wire specification:

1. **Client prepares:** choose the destination service identity, validated recipient-key identifier, protocol version, and permitted suite.
2. **Client initiates:** generate fresh client-side session randomness and perform ML-KEM encapsulation to the authenticated recipient public key.
3. **Client sends initiation:** transmit the protocol/version/suite identifiers, destination identity, recipient-key identifier, encapsulation ciphertext, client freshness material, and any required authenticated client identity proof.
4. **Service validates:** check framing and bounds, destination and key identifiers, version/suite policy, freshness, client authentication, and authorization policy before accepting the session.
5. **Service decapsulates:** use the corresponding private key and derive the same KEM shared secret.
6. **Both derive candidate session material:** use a reviewed transcript-bound KDF construction to produce independent keys and confirmation material for each direction and purpose.
7. **Service confirms:** return an authenticated key-confirmation response bound to the complete initiation transcript and service identity.
8. **Client verifies:** accept the session only after validating the service confirmation and all identity/transcript bindings.
9. **Application traffic:** protect each request and response using distinct directional traffic keys and authenticated context; enforce replay and idempotency policy independently of AEAD authentication.

No endpoint may treat successful KEM decapsulation alone as peer authentication. No application request may be acted upon before all required authentication, authorization, transcript, and freshness checks complete.

## 4. Transcript binding requirements

The handshake transcript must bind, using an unambiguous canonical encoding, all security-relevant negotiation and identity data, including at least:

- Protocol identifier and exact version.
- Algorithm suite identifier and all relevant parameters.
- Initiator and responder roles.
- Canonical client and service identities.
- Tenant, environment, and API/service scope where applicable.
- Recipient key identifier, version, and authenticated key-record reference or digest.
- KEM encapsulation ciphertext and relevant public-key binding.
- Client and server freshness values or challenges.
- Client authentication method and a non-secret reference to the authenticated principal, where appropriate.
- Negotiated capabilities and extensions.
- Any handshake messages that affect security or authorization.

The transcript must prevent:
- Cross-protocol and cross-version substitution.
- Role reversal and reflection.
- Cross-service, cross-tenant, and cross-environment substitution.
- Algorithm downgrade or parameter confusion.
- Recipient-key substitution and stale-key rollback.
- Session splicing or reuse of messages from another handshake.

The canonical encoding, transcript hash, ordering, and treatment of optional fields are unresolved. Do not hash ad hoc string concatenations or serialize native Rust structs as a protocol transcript.

## 5. Key schedule requirements

A reviewed key schedule must:
- Use the ML-KEM shared secret as input key material without exposing it through public byte-export APIs.
- Mix in the complete authenticated handshake transcript and all required context.
- Use explicit domain-separated labels for protocol version, suite, session, direction, and key purpose.
- Derive independent client-to-service and service-to-client traffic keys.
- Derive separate handshake confirmation keys and any nonce/sequence derivation material if required.
- Prevent a key intended for one service, tenant, environment, direction, or purpose from being reused in another.
- Specify output lengths, salt handling, extract/expand behavior, and error handling exactly.
- Define when intermediate and final key material is dropped and what zeroization guarantees are actually provided.

The existing HKDF-SHA-256 integration is a candidate primitive, not a complete key schedule. The exact salt, transcript input, labels, derivation tree, and confirmation construction must be selected and reviewed before implementation.

## 6. Key confirmation and identity semantics

The design must define mutual confirmation of the intended session state.

- The client must verify that the responder possesses the private key corresponding to the authenticated recipient key and has derived the expected session state.
- The responder must verify the initiator's required client authentication and possession/continuity properties before authorizing application traffic.
- Confirmation data must bind roles, identities, suite, version, recipient key identifier, and transcript.
- Confirmation messages must not reveal whether private-key lookup, decapsulation, or individual secret-dependent checks failed.
- Key confirmation does not replace authorization and does not independently authenticate a client unless a reviewed client-authentication mechanism is explicitly bound into the handshake.

The exact MAC or confirmation mechanism and whether confirmation is one-way or mutual remain open.

## 7. Session lifecycle

A future protocol specification must define:
- Session identifier generation and uniqueness.
- Maximum session lifetime and idle timeout.
- Maximum messages and bytes per directional traffic key.
- Sequence-number width, allocation, and exhaustion behavior.
- Rekey and key retirement rules.
- Key rotation during active sessions.
- Handling of service restart, failover, clock skew, and lost state.
- Whether resumption is allowed; if so, its anti-replay and forward-secrecy properties.
- Secure termination and erasure expectations.

Do not assume forward secrecy or post-compromise recovery from static recipient-key ML-KEM encapsulation alone. Those properties require an explicit protocol construction and review.

## 8. Failure and downgrade behavior

Handshake processing must fail closed for:
- Unsupported protocol version or algorithm suite.
- Invalid or unauthenticated recipient-key record.
- Wrong service, tenant, or environment binding.
- Malformed or oversized messages.
- Invalid client authentication or authorization.
- Duplicate or stale initiation.
- Transcript mismatch or failed key confirmation.
- Decapsulation or KDF failure.
- Expired or revoked key material.

No automatic fallback to weaker algorithms or unauthenticated key sources is permitted. Error responses must not become a useful oracle for distinguishing secret-dependent failures. Resource limits and rate controls must apply before expensive operations.

## 9. Required review and test gates

Before implementation:
1. Select and document a reviewed handshake construction rather than inventing one.
2. Review the complete transcript and canonical encoding.
3. Review the KDF extraction/expansion tree, labels, salts, and output lengths.
4. Review key confirmation and client authentication binding.
5. Analyze forward secrecy, compromise, replay, downgrade, and key rotation properties.
6. Define state-machine transitions and failure behavior.
7. Obtain independent cryptographic/protocol review.
8. Build two independently implemented endpoints and verify interoperability.

Required negative tests include role reflection, cross-service substitution, cross-tenant substitution, version/suite downgrade, altered KEM ciphertext, transcript tampering, wrong recipient-key ID, stale key record, duplicate initiation, replayed confirmation, wrong-direction key use, key-confirmation failure, and session-state rollback.

## 10. Open decisions

- Which reviewed handshake pattern is appropriate for this client-to-service model?
- What authenticated key-package format and trust-anchor mechanism will be used?
- Which post-quantum signature or hybrid authentication profile, if any, is required?
- What exact transcript encoding and hash will be used?
- What is the exact HKDF-SHA-256 derivation tree and label registry?
- What confirmation mechanism and client-authentication binding are required?
- How are session identifiers, sequence numbers, replay state, and failover handled?
- What session lifetime, traffic limits, rekey, and resumption policy apply?
- Which HTTP framework and non-Rust client implementations must interoperate?

## 11. Current implementation boundary

This document adds no handshake or cryptographic code. The existing ML-KEM-768, HKDF-SHA-256, and AES-256-GCM-SIV APIs are experimental primitives, not a secure session protocol. Passing unit tests, sample vectors, or interoperability tests for individual primitives does not establish protocol security, FIPS validation, certification, side-channel resistance, independent audit, or production readiness.
