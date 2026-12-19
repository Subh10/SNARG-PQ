# AEGIS-PQ protocol v1: design requirements and open decisions

**Status:** requirements and threat-model document only. This is not a wire-protocol specification, cryptographic construction, or implementation plan ready for production. It is intentionally stacked on the feature-gated primitive work and does not change the public API.

## 1. Scope

The current Integrate branch provides three opt-in primitives:

- ML-KEM-768 for establishing a shared secret.
- HKDF-SHA-256 for deriving key material.
- AES-256-GCM-SIV for authenticated encryption.

These primitives do not, by themselves, define a secure messaging protocol. A protocol layer must specify how peers authenticate keys and identities, bind negotiation and context, prevent replay, encode messages, rotate keys, and handle failures.

This document records requirements that must be resolved before implementing a protocol layer.

## 2. Threat model to make explicit

The protocol design must state whether it protects against:

- Passive network observation.
- Active message modification, injection, reordering, duplication, and replay.
- Unknown or substituted recipient public keys.
- Downgrade and algorithm-confusion attempts.
- Cross-protocol and cross-session ciphertext substitution.
- Compromise of a long-term identity key versus compromise of an ephemeral KEM key.
- Loss, rollback, or concurrent access to replay state.

Out of scope until explicitly added: traffic-analysis resistance, anonymity, metadata confidentiality, deniable authentication, group messaging, and post-compromise recovery.

## 3. Peer identity and authentication

ML-KEM encapsulation to a public key does not authenticate the owner of that key or authenticate the sender.

Before protocol implementation, select and document an authenticated key-distribution model. Candidates include an application-authenticated public-key directory, certificate-backed identity, or a pre-established authenticated channel. The protocol must define:

- How recipient public keys are obtained, validated, rotated, and revoked.
- How sender identity is authenticated, if sender authentication is required.
- Which identity and key identifiers are bound to the session.
- How key substitution and stale-key attacks are detected.
- Whether authentication is mutual or one-way.

Do not silently treat successful AEAD decryption as proof of a human, organization, or sender identity.

## 4. Transcript and context binding

A future protocol specification must define one canonical, unambiguous encoding of the handshake transcript. The authenticated transcript should bind at least:

- Protocol name and version.
- Negotiated algorithm suite and parameter set.
- Initiator and responder roles.
- Authenticated peer identities and key identifiers.
- Relevant ephemeral public keys and the ML-KEM ciphertext.
- Session-specific nonces or challenges.
- Any negotiated capabilities that affect interpretation.

The key schedule must derive distinct keys for distinct purposes and directions using explicit, domain-separated labels. Reusing one derived key for both directions or for unrelated purposes must be prohibited. Exact transcript hashing, encoding, labels, and key schedule remain open pending cryptographic review.

## 5. Replay and message ordering

AES-GCM-SIV authentication does not provide replay protection. A protocol must define:

- A unique session identifier.
- Per-direction sequence numbers or another rigorously specified freshness mechanism.
- Receiver-side duplicate detection and ordering policy.
- Replay-state persistence and behavior after restart or state rollback.
- Handling of concurrent message delivery and retransmission.
- Session expiry and key retirement.

Replay checks must be performed before application side effects. A valid old ciphertext must not cause a payment, command, or other consequential action to execute again.

## 6. Message framing and versioning

The wire format must be specified independently of Rust struct layout. It must define:

- A fixed protocol identifier and version.
- A strict algorithm-suite identifier; unknown or unsupported suites fail closed.
- Length-delimited, canonical encoding for all fields.
- Bounds for KEM ciphertext, nonce, AAD, ciphertext, and total message size.
- Required versus optional fields and extension handling.
- How the KEM ciphertext, session metadata, AEAD nonce, and AEAD ciphertext are transported.
- AAD construction from canonical header bytes.
- Error behavior that does not leak sensitive parsing or authentication distinctions.

No serialization format is selected in this document.

## 7. Key lifecycle and operational behavior

The protocol design must specify:

- Whether recipient KEM keys are static, rotated, or ephemeral.
- Session-key lifetime and message-count limits.
- Re-keying and session termination behavior.
- Secure handling of key material across process boundaries.
- Behavior when a peer loses session or replay state.
- Logging rules that exclude secrets and plaintext.
- Resource limits and denial-of-service controls.

Forward secrecy, recovery after key compromise, and asynchronous/offline delivery require explicit analysis; they must not be inferred from using ML-KEM alone.

## 8. Failure handling

The protocol must fail closed on malformed framing, unknown versions, unsupported suites, invalid identities, transcript mismatch, replay, and AEAD authentication failure. It must not expose unauthenticated plaintext or trigger application actions before all relevant authentication and replay checks pass.

Externally visible errors should avoid creating a useful oracle. Internal diagnostics must not log private keys, shared secrets, derived keys, or plaintext.

## 9. Required review gates before implementation

1. Independent cryptographic review of the primitive composition and key schedule.
2. A written threat model and explicit security goals.
3. A reviewed canonical transcript and wire-format specification.
4. A replay-state design, including restart and concurrency behavior.
5. Negative tests for downgrade, identity substitution, transcript mismatch, replay, reordering, truncation, malformed lengths, and cross-session substitution.
6. Interoperability tests between at least two independently implemented peers.
7. Resource-exhaustion and parser-fuzzing plans.
8. Clear statements of what is not provided: no automatic FIPS validation, security certification, or independent audit.

## 10. Open decisions

The following are deliberately unresolved:

- One-way versus mutual peer authentication.
- Authenticated key-distribution mechanism.
- Canonical transcript encoding and transcript hash.
- Directional key schedule and key-confirmation design.
- Wire encoding and version negotiation.
- Replay-state persistence model.
- Session lifetime, re-keying, and key rotation.
- Whether protocol v1 targets request/response APIs, asynchronous messaging, or both.

These decisions should be made against a concrete application threat model and reviewed before coding. The current ML-KEM/HKDF/AEAD APIs remain primitive building blocks, not a complete protocol.
