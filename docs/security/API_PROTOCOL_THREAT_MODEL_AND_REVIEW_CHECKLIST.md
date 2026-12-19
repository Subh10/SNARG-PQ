# AEGIS-PQ API profile: consolidated threat model and review checklist

**Status:** pre-implementation threat model for independent review. This is not a completed security assessment, protocol specification, or implementation approval.

## 1. System under consideration

The proposed system provides application-layer protection for synchronous API requests and responses between a client and a destination application service. The intended property is that selected payloads remain confidential and authenticated between those endpoints even when network intermediaries terminate TLS.

TLS 1.3 remains mandatory on every network hop. AEGIS-PQ is intended to supplement, not replace, transport security.

### Trust boundaries

- **Client endpoint:** trusted to handle its own plaintext, credentials, private keys, and authorization context.
- **Destination service endpoint:** trusted to handle plaintext, private keys, authorization decisions, replay state, and application side effects.
- **Intermediaries:** gateways, reverse proxies, load balancers, service meshes, observability providers, and other infrastructure are not trusted with protected payload plaintext under the target threat model.
- **Key-distribution trust anchor:** authenticates the binding between a service identity and its recipient KEM public key. Its compromise can enable key substitution.
- **Identity provider / client-authentication system:** authenticates the caller or workload; compromise can enable impersonation within its authority.
- **Replay/idempotency store:** security-critical state; rollback, split-brain, or non-atomic updates can permit duplicate execution.

The actual deployment topology and which components are inside each trust boundary must be documented per integration.

## 2. Security objectives

The protocol should aim to provide:

1. Payload confidentiality from the client to the intended destination service, across untrusted TLS-terminating intermediaries.
2. Payload integrity and authenticity between the session endpoints.
3. Explicit binding to service identity, client identity where required, tenant, environment, protocol version, algorithm suite, session, direction, and request/response association.
4. Protection against message replay and cross-session or cross-request substitution, subject to correctly maintained receiver state.
5. Fail-closed behavior for malformed, unauthenticated, unsupported, expired, or revoked protocol inputs.
6. Bounded parsing and cryptographic work to limit denial-of-service exposure.
7. Clear key lifecycle, rotation, revocation, and incident-response behavior.

These are design goals, not claims that the current code provides them.

## 3. Non-goals and residual exposure

The initial profile does not claim to provide:
- Metadata confidentiality, traffic-analysis resistance, anonymity, or concealment of timing, size, routing, or communication relationships.
- Protection against compromise of either plaintext endpoint, its operating system, process memory, credentials, or application logic.
- Application authorization or business-policy enforcement.
- Availability against network or resource-exhaustion attacks.
- Automatic forward secrecy or post-compromise recovery.
- Secure group messaging, asynchronous queues, streaming, offline delivery, or multi-party sessions.
- FIPS validation, certification, formal verification, side-channel resistance, or independent audit.

Opaque payloads may prevent gateways and WAFs from inspecting application content. Rate limiting, routing, observability, incident response, and abuse controls must be redesigned without silently moving trust to intermediaries.

## 4. Adversary capabilities

Assume an attacker may:
- Observe, record, delay, drop, reorder, duplicate, and inject network messages.
- Modify outer HTTP metadata and attempt request/response confusion.
- Operate or compromise an intermediary that terminates TLS.
- Submit malformed, oversized, deeply nested, duplicated, or non-canonical messages.
- Replay previously valid requests, responses, or handshakes.
- Attempt service, tenant, environment, identity, key, version, and algorithm substitution.
- Exploit stale caches, key rotation races, replay-store rollback, concurrent workers, and service failover.
- Trigger retries and ambiguous outcomes around non-idempotent application side effects.
- Exploit error messages, logs, metrics, and timing for information leakage.
- Cause resource exhaustion through expensive key operations, parsing, concurrency, and decompression.

The model does not assume an attacker can directly read endpoint secrets unless the endpoint itself is compromised; endpoint compromise is treated as a separate catastrophic boundary failure.

## 5. Threat register

| ID | Threat | Required mitigation / evidence | Residual concern |
|---|---|---|---|
| T-01 | Recipient public-key substitution | Authenticated service-key binding, identity/environment/tenant scope, key ID and validity checks, anti-rollback | Trust-anchor or signing-authority compromise |
| T-02 | Client impersonation | Established client authentication bound to session; authorization at destination | Identity-provider or credential compromise |
| T-03 | Algorithm/version downgrade | Explicit suite negotiation, transcript binding, fail-closed unsupported suite handling | Policy misconfiguration |
| T-04 | Cross-service or cross-tenant substitution | Canonical identity and scope binding in authenticated transcript and messages | Incorrect identity canonicalization |
| T-05 | Transcript or handshake splicing | Reviewed canonical transcript, role binding, key confirmation | Construction-specific protocol flaws |
| T-06 | KEM decapsulation misuse | Authenticated recipient-key record; no assumption that KEM authenticates owner | Static-key compromise and protocol-specific properties |
| T-07 | Request/response tampering | Authenticate all semantic fields and payload; bind response to request/session | Incorrect field coverage |
| T-08 | Replay or duplicate side effect | Authenticated sequence/freshness, durable replay state, atomic idempotency | Store rollback, split-brain, transaction gaps |
| T-09 | Cross-direction or cross-session substitution | Independent directional keys and authenticated session/direction/request identifiers | Key-schedule or state-machine errors |
| T-10 | Parser ambiguity / request smuggling | Canonical length-delimited format, duplicate rejection, strict HTTP normalization rules | Proxy/framework behavior differences |
| T-11 | Denial of service | Size/concurrency limits, pre-auth rate controls, bounded parsing, cost-aware admission | Distributed resource exhaustion |
| T-12 | Error oracle / secret leakage | Uniform external failures, secret-safe telemetry, no plaintext before authentication | Timing and implementation leakage |
| T-13 | Key rotation / revocation race | Versioned key records, cache expiry, revocation and overlap policy, rollback protection | Offline clients and stale replicas |
| T-14 | Endpoint compromise | Harden endpoints, isolate keys, minimize plaintext lifetime, incident response | Plaintext is necessarily present at endpoints |
| T-15 | Intermediary policy gap | Explicit WAF/rate-limit/logging design for opaque payloads | Reduced inspection and operational visibility |
| T-16 | Misleading security claims | Explicit evidence levels and non-goals; independent review and validation boundaries | Marketing or downstream misuse |

## 6. Critical protocol invariants

The eventual protocol specification and implementation must preserve these invariants:

- No KEM public key is trusted solely because it was retrieved from a URL or presented by a peer.
- KEM encapsulation/decapsulation does not authenticate the recipient's identity.
- TLS peer authentication does not automatically authenticate a separate application-layer KEM key unless an explicit validated binding connects them.
- No plaintext reaches application handlers before envelope authentication succeeds.
- No business side effect occurs before identity, authorization, freshness, replay, and idempotency checks succeed.
- A response is accepted only for the correct session, direction, and originating request.
- A key is never reused across directions or purposes unless a reviewed specification explicitly requires and justifies it.
- Unknown critical fields, versions, and suites are rejected; no silent downgrade occurs.
- Replay protection survives restart, failover, concurrent processing, and storage rollback within the stated deployment assumptions.
- Errors and telemetry never expose private keys, KEM shared secrets, derived keys, bearer tokens, or protected plaintext.
- Resource limits are applied before large allocations or expensive cryptographic operations.

## 7. Required architecture decisions

Before a protocol implementation begins, reviewers must resolve and document:

1. Authenticated service-key package format, trust anchor, signing/authentication mechanism, tenant/environment binding, rotation, revocation, and anti-rollback.
2. Client-authentication mechanism and exactly how client identity is bound to the session.
3. Reviewed handshake construction and its security properties.
4. Canonical transcript encoding, transcript hash, and message ordering.
5. Key schedule, domain-separated labels, directional keys, key confirmation, and key erasure claims.
6. Forward-secrecy and compromise analysis for static versus ephemeral recipient keys.
7. Canonical envelope format and authenticated HTTP/application context.
8. Replay-store consistency, sequence allocation, failover, and transactional idempotency model.
9. Session lifetime, traffic limits, rekey, termination, and resumption policy.
10. Intermediary behavior, WAF compatibility, observability, abuse prevention, and incident response.
11. Supported client/server languages, implementation independence, and interoperability requirements.

## 8. Review checklist

### Cryptographic and protocol review
- [ ] Reviewer has examined the complete protocol, not isolated primitives only.
- [ ] Handshake construction is based on an established, reviewed design.
- [ ] Service identity and recipient-key authenticity are explicitly bound.
- [ ] Client authentication and authorization are separate and correctly bound.
- [ ] Transcript encoding is canonical and complete.
- [ ] Key schedule labels, inputs, outputs, and direction separation are specified.
- [ ] Key confirmation and failure behavior are specified.
- [ ] Forward-secrecy and compromise claims are justified, or explicitly disclaimed.
- [ ] Nonce and per-key usage limits are specified.
- [ ] Key rotation, revocation, and cache rollback are addressed.

### Message format and state machine
- [ ] Wire format is versioned, canonical, and length-delimited.
- [ ] All semantically relevant request/response fields are authenticated.
- [ ] HTTP normalization and proxy rewriting behavior are specified.
- [ ] Replay state is durable and concurrency-safe.
- [ ] Idempotency is atomic with application side effects.
- [ ] Session expiry, rekey, restart, and failover are specified.
- [ ] Parser limits and extension criticality are explicit.
- [ ] Errors fail closed and do not leak secret-dependent distinctions.

### Implementation and validation
- [ ] Two independently implemented endpoints interoperate.
- [ ] Negative tests cover substitution, downgrade, reflection, replay, tampering, and wrong-direction use.
- [ ] Parser fuzzing and resource-exhaustion testing are completed.
- [ ] Concurrency, restart, failover, and replay-store rollback are tested.
- [ ] Logs and telemetry are checked for secret/plaintext leakage.
- [ ] Deployment-specific WAF, gateway, rate-limit, and observability controls are reviewed.
- [ ] Independent cryptographic review findings are resolved or explicitly tracked.
- [ ] Claims are limited to the evidence actually obtained.

## 9. Evidence levels and release gates

Use these evidence labels consistently:

- **Designed:** requirements and threat model documented.
- **Implemented:** code exists; this alone is not proof of correctness.
- **Tested:** named automated tests ran and passed on a specific commit.
- **Interoperable:** two independent implementations exchanged valid and invalid messages as specified.
- **Independently reviewed:** a qualified external reviewer examined the specified scope and published findings.
- **Validated/certified:** only use when the exact applicable formal validation or certification has been obtained.

Passing unit tests, NIST sample vectors, a single implementation's self-test, or primitive interoperability does not establish end-to-end protocol security or formal validation.

## 10. Current AEGIS-PQ evidence boundary

Current work includes experimental ML-KEM-768, HKDF-SHA-256, and AES-256-GCM-SIV primitive integrations and design-stage documents for the API communication profile, recipient-key identity, session/key schedule, and message framing.

The protocol handshake, authenticated key directory, canonical transcript, final key schedule, wire format, replay-state implementation, and two-party independent interoperability are not established by those primitive integrations or design documents.

No claim is made here of end-to-end post-quantum security, FIPS validation, certification, formal verification, side-channel resistance, production readiness, or independent audit.

## 11. Review outcome template

An independent review should record:
- Reviewer identity and relevant expertise.
- Exact commit(s), document versions, and threat-model scope reviewed.
- Assumptions accepted or rejected.
- Findings with severity, rationale, and reproducible evidence.
- Required changes and retest criteria.
- Explicit exclusions and residual risks.
- Review date and whether findings were resolved.

A review of this document alone is a review of the threat model and requirements, not a cryptographic audit of implementation.
