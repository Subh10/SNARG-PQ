# Rustls TLS 1.3 hybrid handshake experiment

This crate is intentionally outside the root Cargo workspace. It is an
interoperability/architecture experiment, not production AEGIS-PQ code.

## Scope

The harness pins Rustls 0.23.48 and selects the AWS-LC crypto provider with
**only** X25519MLKEM768 in its key-exchange group list. It exercises:

- Rustls-to-Rustls TLS 1.3 through a local opaque TCP byte-forwarding proxy.
- A dedicated GitHub Actions integration run through a real HAProxy container in TCP mode. The test client connects only to HAProxy, while the Rustls destination binds a separate backend port; both TLS endpoints assert the negotiated hybrid group.
- OpenSSL 3.5.9 `s_client` to a Rustls TLS 1.3 server.
- Positive mutual TLS, plus rejection of a missing and an untrusted client
  certificate.
- Rejection of a classical-only client and a TLS 1.2-only client.
- TLS 1.3 session resumption, with the second connection explicitly required
  to report Rustls `HandshakeKind::Resumed`. 0-RTT is not enabled or sent.

The proxy forwards encrypted TCP bytes and does not possess TLS keys or
terminate the TLS session. This demonstrates the mechanics of a blind
pass-through topology in a local test; it does not prove deployment gateway
compatibility or that a real intermediary cannot access plaintext through
other channels.

## RFC 10024 wire-format checks

The OpenSSL-to-Rustls test captures the plaintext ClientHello and ServerHello
handshake records at the Rustls server and parses their `key_share`
extensions. It checks:

- The negotiated group identifier is `0x11EC` (X25519MLKEM768).
- The ClientHello share is 1,216 bytes: 1,184 bytes for the ML-KEM-768
  encapsulation key followed by 32 bytes for the X25519 ephemeral public share.
- The ServerHello share is 1,120 bytes: 1,088 bytes for the ML-KEM-768
  ciphertext followed by 32 bytes for the X25519 ephemeral public share.
- The extension/vector lengths and absence of trailing bytes are consistent
  with the parsed structures.

The parser checks the byte boundaries and lengths; it treats the ML-KEM and
X25519 component bytes as opaque. It does not validate ML-KEM polynomial or
ciphertext semantics, independently establish the cryptographic derivation
or order of the combined 64-byte shared secret, or perform the RFC-required
all-zero check on the *derived X25519 shared secret*. That check is performed
inside the TLS implementation and is not observable from these public-key
shares. A successful OpenSSL/Rustls handshake is interoperability evidence,
not a complete RFC 10024 conformance proof.

## Run

From this directory:

    cargo test

The cross-implementation test requires OpenSSL 3.5.9 (or a compatible
OpenSSL 3.5.x build) on `PATH`. Set `OPENSSL_BIN` to its executable when it
is not on `PATH`. The GitHub Actions workflow builds the pinned OpenSSL 3.5.9
release and verifies that the TLS 1.3 group is available before running tests.

## Explicit non-goals and limitations

- No application protocol, authorization, response authentication/binding,
  replay/idempotency, or payload framing is implemented.
- The mTLS fixtures use ephemeral self-signed certificates; they do not
  define production PKI, identity lifecycle, revocation, rotation, or policy.
- No 0-RTT early data is enabled or tested. Replay safety has not been
  established, so 0-RTT remains disabled for this experiment.
- No real gateway, WAF, load balancer, production topology, or deployment
  compatibility has been tested.
- This is not FIPS validation/certification, independent cryptographic review,
  broad RFC 10024 conformance, or production approval.

The experiment must remain isolated until the review and acceptance gates in
PRs #35 and #36 are satisfied.

## Application-layer contract tests (test-only)

The `src/app_security.rs` module adds a small executable model for deny-by-default
principal/tenant/operation/resource authorization and idempotency behavior. Its
tests cover unknown-principal denial, cross-tenant denial, same-key/same-digest
retry behavior, same-key/different-digest rejection, and concurrent duplicate
requests within one process.

This is deliberately a **test-only in-memory contract model**. It is not wired
into a network endpoint, does not authenticate certificates or establish
principal identity, and does not provide durable storage, multi-process
coordination, crash recovery, or exactly-once behavior across external side
effects. Those require a real application service, persistent transaction/state
design, provider reconciliation, and independent review. These tests must not
be interpreted as production authorization or replay protection.
