# Production Trust Infrastructure & Independent Security Readiness

## Status

Design and acceptance plan only. This document does not approve production deployment, external provider dispatch, certification, or security claims.

This milestone follows the experimental end-to-end authenticated workload dispatch acceptance in PR #76. It defines the evidence required before promoting the trust and identity path beyond the experimental harness.

## Security objectives

1. Authenticate workload peers using a deliberately selected, operated, and independently reviewed PKI trust model.
2. Bind every accepted connection to one immutable tenant, environment, verifier profile version, trust domain, and authenticated peer identity.
3. Make certificate issuance, renewal, overlap, revocation, emergency disable, and recovery auditable and fail closed.
4. Ensure production gateway topology preserves the intended end-to-end TLS security properties.
5. Prevent stale connections, stale workers, ambiguous provider outcomes, or configuration drift from bypassing current authorization.
6. Obtain independent cryptographic and protocol review before production security claims.

## Workstream A — PKI and trust-root lifecycle

### Decisions required

- Select the production trust model and CA hierarchy (for example, private enterprise CA, SPIFFE-compatible workload PKI, or customer-managed CA). Do not silently assume the experimental self-signed test CA is production suitable.
- Define root and intermediate key custody, HSM/KMS requirements, signing roles, dual control, backup, disaster recovery, and compromise procedures.
- Define issuer registration and trust-anchor pinning to a server-controlled verifier profile. Never infer a trust anchor from an untrusted peer-presented chain.
- Define leaf certificate profiles: SAN namespace, key usage, extended key usage, algorithms, validity bounds, subject mapping, and prohibited wildcard/CN fallback.
- Define short-lived certificate issuance and renewal with bounded old/new overlap. Profile and connection version pinning must remain immutable.
- Define revocation semantics and freshness: OCSP/CRL or an equivalent authoritative status mechanism, cache bounds, outage behavior, emergency deny, and how existing connections are terminated or re-authorized.
- Define issuer/root rotation, cross-signing policy if any, trust-domain migration, rollback, and recovery.

### Acceptance evidence

- Threat model and signed-off PKI architecture.
- Reproducible issuance and validation tests using the selected production-grade CA integration.
- Tests for wrong root, wrong intermediate, wrong SAN, wrong EKU/key usage, expired/not-yet-valid leaf and issuer, revoked leaf and issuer, stale status, trust-root rotation, and emergency disable.
- Demonstrated private-key non-exportability where required, audited privileged operations, and tested recovery procedures.
- No trust-on-first-use, peer-chain root inference, wildcard identity fallback, or silent trust-profile substitution.

## Workstream B — Authenticated connection and verifier-profile control plane

- Implement a reusable production acceptor that owns the exact TLS verifier configuration and emits an opaque authenticated-connection capability only after successful handshake and policy checks.
- Ensure the verifier profile is server-selected from trusted listener/tenant/environment configuration; do not let requests, model output, job payloads, or clients choose arbitrary profile IDs.
- Resolve the immutable profile version and trust anchor through the durable registry. No "latest" fallback.
- Establish explicit connection lifetime, maximum certificate age, revocation re-check interval, profile disable behavior, and forced connection draining.
- Keep TLS 1.3, mandatory mTLS for internal workload callers, hybrid key exchange policy, downgrade rejection, and 0-RTT disabled for consequential operations unless separately assessed and explicitly approved.
- Validate resumption policy: ticket lifetime, ticket-key generation/rotation/storage/isolation, compromise response, PSK-DHE versus PSK-only acceptance, and whether resumption preserves the required forward-secrecy threat model.
- Use RFC 9266 exporter output only as a non-secret channel-binding value. Never use it as a cryptographic key or standalone authenticator.
- Synchronous responses may be bound to the original authenticated channel. Detached, queued, persisted, or forwarded responses require a separately designed authenticated envelope and key lifecycle before they are accepted.

### Acceptance evidence

- Production library/API tests proving the acceptor and verifier configuration are the same object/configuration used for the handshake.
- Positive and negative tests for profile selection, tenant/environment isolation, profile version pinning, rotation overlap, revocation, resumption, and connection draining.
- Demonstrated channel binding across the actual request/response middleware; no semantic-only verifier presented as cryptographic authentication.
- Security review of all capability constructors and trust boundaries.

## Workstream C — Production gateway and deployment topology

- Select and document the actual ingress, load balancer, service mesh, proxy, and destination topology for each supported deployment mode.
- Distinguish opaque TCP pass-through from TLS termination and backend re-encryption. They are not equivalent security properties.
- Prove where client TLS terminates and which component authenticates the workload certificate.
- Document tenant-aware routing, network segmentation, egress policy, DNS/service discovery, certificate distribution, secrets delivery, observability, and administrative access.
- Define HA/failover behavior without weakening TLS, identity, authorization, or tenant isolation.
- Validate single-tenant, multi-tenant SaaS, and customer-controlled sovereign/on-prem deployments independently where topology differs.
- No PROXY protocol, L7 TLS termination, or alternate backend TLS path may be introduced without explicit threat-model review and tests.

### Acceptance evidence

- Versioned deployment manifests/configuration and threat-model diagrams.
- Packet captures or equivalent reproducible traces showing the actual TLS termination boundary and negotiated protocol/group.
- Tests for wrong destination identity, unavailable backend, failover, routing confusion, downgrade, and tenant-crossing attempts.
- Operational runbooks for rollout, rollback, certificate rotation, incident response, and recovery.

## Workstream D — Runtime authorization and provider-dispatch safety

- Integrate the production authenticated-connection capability with the durable tenant-scoped workload registry, agent identity, invocation binding, grant, execution lease, and atomic dispatch gate.
- Ensure tenant and actor context are established only by trusted server middleware.
- Enforce current certificate, issuer, verifier profile, agent, binding, grant, resource scope, and lease state at the dispatch linearization point.
- Define revocation races and their linearization semantics for certificates, issuers, profiles, grants, bindings, agents, and leases.
- Database fencing alone does not stop a stale worker from sending an external API request. Before enabling provider dispatch, require provider-side idempotency/fencing where supported, durable attempt ledger, bounded retry deadline, authenticated webhook/reconciliation, and an explicit UNKNOWN/manual-review path for ambiguous outcomes.
- No blind retries with a new provider idempotency key. No assumption of universal exactly-once delivery.
- Keep live money movement, capture, refund, payout, transfer, destructive response, or other consequential actions disabled until each action class has its own policy and acceptance evidence.

### Acceptance evidence

- End-to-end tests through the actual production middleware and database, including concurrent revocation/dispatch races.
- Negative tests for every trust, tenant, identity, grant, lease, and provider ambiguity boundary.
- A provider-specific dispatch threat model and reconciliation contract before any external side effect is enabled.
- Explicit operational kill switch and auditable manual recovery.

## Workstream E — Independent cryptographic and protocol review

- Commission an independent reviewer with relevant TLS 1.3, hybrid key exchange, X.509/PKI, workload identity, and protocol implementation experience.
- Provide pinned source revisions, build instructions, test vectors, threat model, design decisions, and known limitations.
- Review protocol composition, rustls/OpenSSL interop assumptions, hybrid group negotiation, downgrade behavior, resumption/0-RTT, certificate validation, channel binding, tenant isolation, and error handling.
- Track findings by severity with owner, remediation commit, regression test, and reviewer closure.
- Re-run the relevant exact-head CI and interop suite after every remediation.
- Do not call an internal test suite an independent audit. Do not claim FIPS validation, classified readiness, defence certification, or procurement eligibility without the applicable formal assessment and evidence.

### Acceptance evidence

- Reviewer identity/qualifications and explicit scope.
- Written report with findings and limitations.
- Remediation and retest evidence for all material findings.
- Documented residual-risk acceptance by an accountable owner.

## Workstream F — Operational security and tenant isolation

- Define per-tenant key/secret boundaries, verifier profiles, issuer mapping, audit access, quotas, rate limits, and control-plane authorization.
- Define secret and signing-key storage, rotation, access logging, break-glass controls, backup, restore, and disaster recovery.
- Define tamper-evident audit export, retention, clock synchronization, monitoring, alerting, and incident evidence preservation.
- Define secure build/release provenance, dependency review, vulnerability response, SBOM, and reproducible release evidence.
- Test tenant isolation across PostgreSQL RLS, application repositories, caches, queues, logs, metrics, object storage, model/RAG context, and administrative workflows.

## Required milestone gates

A workstream is not complete because its design document exists. Each gate requires implementation evidence, negative tests, exact-head CI, and review.

1. **G1 — PKI architecture and provider selection:** approve CA/trust model, key custody, issuer operations, certificate profile, revocation source, and rotation plan.
2. **G2 — Production certificate lifecycle:** implement issuance, renewal, revocation freshness, emergency disable, and recovery against the selected CA.
3. **G3 — Production verifier and connection lifecycle:** reusable acceptor, immutable profile selection, revocation handling, resumption policy, and connection draining.
4. **G4 — Deployed gateway topology:** prove actual TLS termination, routing, hybrid negotiation, failover, and tenant isolation in representative deployments.
5. **G5 — Runtime dispatch hardening:** integrate the production trust capability with current authorization and provider-specific durable reconciliation; external dispatch remains disabled until separately approved.
6. **G6 — Independent review and remediation:** complete external cryptographic/protocol review and close material findings.
7. **G7 — Operational readiness:** incident runbooks, key recovery, monitoring, audit, tenant-isolation evidence, release provenance, and residual-risk sign-off.

## Non-goals and prohibited claims

- This plan does not authorize custom cryptographic protocols or custom TLS handshakes.
- This plan does not select a CA vendor, HSM, cloud, service mesh, or production gateway product.
- The experimental self-signed CA, loopback TCP test, and test-only verifier helpers are not production PKI evidence.
- Passing CI is necessary but not sufficient for security approval.
- No production provider dispatch, live financial operation, FIPS validation, classified-ready, defence-certified, or independently audited claim is authorized by this document.

## Exit criteria

The milestone is complete only when all seven gates have evidence, all material independent-review findings are closed or formally risk-accepted, production deployment topologies are tested, and an explicit production security approval is recorded. Until then, keep the platform in experimental/pre-production status and keep external consequential dispatch disabled.
