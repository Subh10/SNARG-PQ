# API profile: encrypted request/response framing requirements

**Status:** design-stage requirements. This document does not define a finalized wire format, canonical HTTP mapping, serialization schema, or production protocol.

## 1. Scope

The first API profile targets bounded synchronous request/response exchanges between one client and one destination application service. The protected application payload must remain confidential and authenticated across TLS-terminating intermediaries. TLS 1.3 remains mandatory for transport security.

The profile does not initially cover streaming, multipart uploads, WebSockets, server-sent events, asynchronous queues, group messaging, or offline delivery. These require separate framing and lifecycle analysis.

## 2. Layering model

Keep four layers distinct:

1. **Transport:** TLS 1.3 protects each network hop and authenticates its transport peer.
2. **Application envelope:** AEGIS-PQ protects the selected request or response payload between the client and destination service.
3. **Application identity and authorization:** established identity mechanisms authenticate the caller and authorize the operation.
4. **Replay/idempotency state:** service-side application state prevents duplicate execution and enforces request freshness.

A valid envelope does not, by itself, authorize an operation or guarantee that it has not been replayed.

## 3. Conceptual envelope fields

A future versioned envelope should carry a strictly defined set of fields. Candidate logical fields are:

### Public routing and parsing metadata

- Protocol identifier and version.
- Message type (request or response).
- Algorithm suite identifier.
- Destination service identifier or opaque routing identifier.
- Recipient key identifier / key epoch as required by session establishment.
- Session identifier.
- Request identifier.
- Direction and sequence number.
- Content type and declared payload length.
- Protected payload bytes.

### Authenticated context

All fields that affect interpretation, routing, authorization, session selection, or response association must be authenticated. The future specification must state exactly which public fields are included in AEAD associated data and in what canonical byte representation.

Do not assume that placing a field in an envelope automatically authenticates it. Do not trust mutable outer HTTP headers as authenticated context unless their canonical values are included in the protected context and verified by the destination service.

### Secret material

Private keys, KEM shared secrets, derived traffic keys, bearer credentials, and plaintext must not be serialized into diagnostic metadata or emitted in logs.

The list above is conceptual, not a schema. Field names, integer widths, encodings, optionality, and ordering remain undecided.

## 4. Request binding

The request protection profile must define a canonical representation for every request property whose alteration could change its meaning. Candidates include:

- HTTP method.
- Canonical destination service identity / authority.
- Canonical path and query representation.
- Content type and content encoding.
- API version.
- Selected application headers that affect authorization or semantics.
- Session identifier, request identifier, direction, and sequence number.
- Body length and body bytes.

The design must explicitly decide how to handle percent-encoding, repeated query parameters, header case, whitespace, duplicate headers, hop-by-hop headers, proxy-added headers, content decompression, and path normalization. Different canonicalization at client and server can cause request confusion or signature/AEAD binding gaps.

Do not canonicalize by concatenating strings with delimiters. Use a specified, unambiguous, length-delimited encoding and test cross-language equivalence.

## 5. Response binding

The response must be cryptographically associated with the exact originating request and session. Its authenticated context should cover, as specified by the final protocol:

- Protocol and suite version.
- Session identifier and response direction.
- Original request identifier and sequence reference.
- Response status code.
- Content type and content encoding.
- Selected response headers that affect interpretation.
- Response body length and bytes.

A response from another session, another request, or the wrong direction must not be accepted. The client must not accept an unauthenticated outer status code as the semantic result of a protected operation without an explicit protocol rule.

## 6. Replay, ordering, and idempotency

The envelope must include sufficient authenticated freshness and association data for the receiver to consult replay state.

The final protocol must define:
- Per-direction sequence number allocation and uniqueness.
- Duplicate, stale, out-of-order, and skipped sequence behavior.
- Session expiration and sequence exhaustion.
- Replay-state persistence across restart and failover.
- Atomic interaction between replay acceptance, authorization, idempotency records, and side effects.
- Retry behavior after network timeouts or lost responses.
- Idempotency scope, retention period, and conflict behavior.

For consequential operations, acceptance of a request and recording its idempotency result must be transactionally coupled to the side effect or use a reviewed equivalent. A replay cache that can be bypassed by concurrent workers or lost on restart is insufficient.

## 7. Encoding, parser safety, and limits

The final wire format must use a canonical, versioned, length-delimited encoding. It must not depend on Rust memory layout, compiler version, map iteration order, or implicit serializer defaults.

Before implementation, specify hard limits for:
- Total envelope size.
- Header and metadata size.
- Identifier and string lengths.
- Ciphertext and plaintext sizes.
- Number of optional fields and extensions.
- Decompression ratio and post-decompression size, if compression is supported.
- Per-session outstanding requests and concurrent decryptions.

Parser requirements:
- Reject duplicate fields where ambiguity is possible.
- Reject unknown critical fields and unsupported versions/suites.
- Define extension handling and criticality explicitly.
- Check integer overflow and length arithmetic.
- Reject truncation, trailing garbage, invalid encodings, and non-canonical forms.
- Apply resource limits before allocating large buffers or invoking expensive cryptographic operations.
- Fail closed; never guess missing fields or silently normalize malformed input.

Compression should be disabled initially unless a specific requirement and compression-oracle analysis justify it.

## 8. Error handling and information leakage

Externally visible errors must not expose whether a private-key lookup, decapsulation, key confirmation, or individual secret-dependent authentication step failed. Error categories may be recorded internally only when they do not leak secrets and are protected by access controls.

No plaintext may be released to application handlers before authentication succeeds. No application side effect may occur before identity, authorization, freshness, and idempotency checks complete.

Logs and telemetry may include bounded non-secret correlation identifiers and coarse failure categories, but must not include plaintext, private keys, shared secrets, derived keys, access tokens, or full sensitive headers.

## 9. HTTP integration constraints

The initial integration should avoid changing the meaning of HTTP routing in ways intermediaries cannot safely handle.

The design must determine:
- Which outer HTTP method/path/authority fields are used only for routing and which are authenticated inside the envelope.
- Whether all requests use a single stable outer route or preserve method/path.
- How gateways perform rate limiting and coarse routing without inspecting plaintext.
- How content length, content encoding, caching, retries, and status codes interact with the protected envelope.
- How the server maps an authenticated inner operation to an allowed route.
- How request bodies are buffered or streamed within strict bounds.

Gateways must not be treated as authorization authorities for protected inner operations unless the trust model explicitly grants that role.

## 10. Required test matrix

Before implementation is considered reviewable, tests must cover:

- Request method, authority, path, query, selected-header, and body tampering.
- Response status/header/body tampering.
- Cross-session and cross-request response substitution.
- Wrong direction and wrong sequence number.
- Duplicate, stale, reordered, and concurrent replay attempts.
- Duplicate idempotency keys with matching and conflicting payloads.
- Malformed lengths, integer overflow, truncation, trailing bytes, duplicate fields, unknown critical extensions, and oversized payloads.
- Different language implementations producing identical canonical bytes.
- Proxy rewriting and header normalization behavior.
- Process restart, failover, and replay-store rollback.
- No plaintext release or side effect on any rejected message.

Fuzzing and resource-exhaustion testing are required for the parser and state machine.

## 11. Open decisions

- Which canonical serialization format and exact schema should be used?
- Which HTTP fields are inside authenticated context versus outer routing metadata?
- Will the first version use a stable outer route or preserve original HTTP routing?
- What are the initial maximum sizes and concurrency limits?
- Is compression needed at all?
- How are streaming and large payloads handled in a later version?
- What replay-store consistency and transactional idempotency model is available?
- Which client/server languages and HTTP frameworks must interoperate?

## 12. Implementation gate

Do not implement framing until the handshake, identity, transcript, key schedule, and replay-state designs are reviewed together. The final wire specification must be reviewed as one complete protocol, not as independent message-format decisions.

This document adds no code or protocol implementation. Existing ML-KEM-768, HKDF-SHA-256, and AES-256-GCM-SIV integrations remain experimental primitives. No FIPS validation, certification, side-channel resistance, independent audit, or production readiness is claimed.
