# AEGIS-PQ Integrate: independent protocol review package

**Status:** reviewer briefing; not a security assessment or approval.  
**Review target:** API-first, synchronous request/response application-layer protection across TLS-terminating intermediaries.  
**Requested outcome:** independent findings and design recommendations before protocol construction is selected or implemented.

## 1. Review request

We are seeking an independent review by a qualified cryptographic protocol/security engineer. The requested review should challenge the threat model and architecture, identify unsafe assumptions, and recommend an established protocol construction where appropriate.

This is not a request to endorse AEGIS-PQ, certify an implementation, or audit a production deployment. Please decline or narrow the scope if the required expertise or evidence is unavailable.

## 2. Exact scope

Review the following design documents as one connected proposal:

1. `docs/protocol/PROTOCOL_V1_DESIGN_REQUIREMENTS.md` — protocol requirements and initial threat model.
2. `docs/protocol/API_COMMUNICATION_PROFILE.md` — API request/response profile and TLS/intermediary boundary.
3. `docs/protocol/API_KEY_IDENTITY_DESIGN.md` — service identity and recipient-key authenticity.
4. `docs/protocol/API_SESSION_AND_KEY_SCHEDULE_DESIGN.md` — session establishment, transcript binding, directional keys.
5. `docs/protocol/API_MESSAGE_FRAMING_DESIGN.md` — request/response framing, replay, idempotency and parser requirements.
6. `docs/protocol/API_THREAT_MODEL_AND_REVIEW_CHECKLIST.md` — consolidated threats, invariants and review gates.

The proposed primitive work in the stacked Integrate PRs (#1, #3, #5, #6) may be inspected as context, but the primary requested scope is protocol architecture. A code-level cryptographic audit is a separate, explicitly scoped engagement.

## 3. System and threat-model summary

The intended plaintext endpoints are the API client and destination application service. Gateways, reverse proxies, load balancers, service meshes and third-party infrastructure may terminate TLS but are not trusted with protected application payload plaintext.

TLS 1.3 remains mandatory on every network hop. The proposed application-layer envelope supplements TLS; it does not replace it.

The design must account for:
- Service recipient-key substitution and identity/tenant/environment confusion.
- Client authentication and authorization binding.
- Downgrade, transcript splicing, reflection and cross-session substitution.
- Replay, duplicate side effects, retries, idempotency and replay-store rollback.
- HTTP canonicalization, proxy rewriting, parser ambiguity and oversized inputs.
- Key rotation, revocation, stale caches, service failover and session lifecycle.
- Operational consequences of opaque payloads for WAF inspection, observability and abuse prevention.

Metadata confidentiality, endpoint compromise protection, anonymity, availability guarantees, automatic forward secrecy, post-compromise recovery, and asynchronous/group messaging are not claimed.

## 4. Questions requiring independent answers

Please address each question with a rationale and references to established standards or reviewed constructions where applicable.

### A. Is this the right problem and trust boundary?
- Is application-layer protection across TLS-terminating intermediaries justified for the stated deployment?
- Which intermediary functions become unsafe or impractical when payloads are opaque?
- Are any trust boundaries or attacker capabilities missing?

### B. Key establishment and authentication
- Should AEGIS-PQ adopt an established authenticated key-establishment protocol or a standardized hybrid construction rather than design a new handshake?
- How should the service's ML-KEM recipient key be authenticated and bound to service, tenant and environment identity?
- How should client/workload authentication be bound to the session?
- What is the defensible role, if any, for ML-DSA or hybrid signatures? Do not assume that combining algorithms ad hoc creates a secure hybrid.

### C. Transcript and key schedule
- Which established transcript encoding/hash and key schedule should be adopted?
- Are role, identity, key identifier, suite, version, freshness, request/response association and direction bound completely?
- Are key confirmation and failure semantics adequate?
- What can and cannot be claimed about forward secrecy for static versus ephemeral recipient keys?

### D. Message protection and state
- Is the proposed request/response envelope model sound?
- Which HTTP fields should be authenticated, and how should normalization and intermediary rewriting be handled?
- What replay-store consistency and atomic idempotency properties are required to prevent duplicate side effects?
- Are nonce generation and per-key usage limits appropriate for the selected AEAD?

### E. Implementation and deployment
- What independent implementations, interoperability tests, fuzzing and operational tests are release blockers?
- Which security properties cannot be established by unit tests or primitive known-answer tests?
- What should be removed, redesigned or deferred before implementation?

## 5. Evidence available and limitations

The repository contains experimental, feature-gated ML-KEM-768, HKDF-SHA-256 and AES-256-GCM-SIV primitive integration work, plus automated tests and interoperability workflows described in the relevant PRs.

Those artifacts do not establish a complete authenticated handshake, end-to-end API protocol, authenticated key directory, final transcript or key schedule, replay-state implementation, or independent two-party protocol interoperability.

NIST ACVP sample vectors are sample-vector tests, not ACVP validation or FIPS certification. Primitive interoperability is not end-to-end protocol security. No independent audit, formal verification, side-channel assessment, production readiness, FIPS validation or certification is claimed.

## 6. Expected review deliverable

Please provide a written report containing:

- Reviewer name/organization and relevant protocol/cryptography experience.
- Exact commit SHAs and document scope reviewed.
- Assumptions accepted, rejected or requiring evidence.
- Findings with severity (Critical/High/Medium/Low/Informational), affected section, rationale and reproducible scenario.
- Recommended established standards/constructions and why they fit.
- Required changes before protocol specification, implementation and deployment.
- Retest criteria and residual risks.
- Explicit exclusions (for example, source-code audit or deployment review not performed).

A review of the documents alone must be described as a design/threat-model review, not a cryptographic implementation audit.

## 7. Review acceptance gates

Do not begin protocol implementation until:
- The reviewer has assessed the complete connected design, not isolated primitive choices.
- Critical and High findings are resolved or the design is rejected/redesigned.
- The handshake, identity binding, transcript, key schedule, replay and framing choices are grounded in established reviewed constructions.
- The revised design has a clear normative specification and testable security invariants.
- A separate implementation review plan is approved.

Do not mark a gate complete merely because a review request was sent or a reviewer acknowledged receipt.

## 8. Repository entry points

- Repository: https://github.com/Subh10/Subh10-aegis-pq
- Consolidated threat model: https://github.com/Subh10/Subh10-aegis-pq/blob/main/docs/protocol/API_THREAT_MODEL_AND_REVIEW_CHECKLIST.md
- Protocol design requirements: https://github.com/Subh10/Subh10-aegis-pq/blob/main/docs/protocol/PROTOCOL_V1_DESIGN_REQUIREMENTS.md

This package is an invitation to challenge the design. A recommendation to adopt an existing protocol, substantially narrow the scope, or stop the proposed construction is an acceptable and valuable review outcome.
