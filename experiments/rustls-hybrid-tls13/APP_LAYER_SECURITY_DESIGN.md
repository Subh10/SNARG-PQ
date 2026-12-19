# Application-layer security design gates

**Status:** Proposed design guidance for review; not an implemented protocol or production approval.

This document records the application-layer controls that must sit above the experimental TLS 1.3 X25519MLKEM768 transport. TLS protects a live channel; it does not by itself define business authorization, durable replay handling, idempotency, or the meaning of an application response.

## 1. Security boundary and assumptions

- Treat TLS 1.3 with the selected hybrid group and mutually authenticated peers as transport protection only.
- Derive the caller identity from a validated certificate or another explicitly reviewed workload-identity mechanism. Never trust a caller-supplied identity, tenant, role, or authorization scope.
- Bind the authenticated transport identity to a server-side principal and policy record. Define certificate-to-principal mapping, allowed issuers, name/SAN constraints, revocation/expiry behavior, rotation overlap, and emergency disablement before deployment.
- Authorize every operation at the application boundary. A successful TLS or mTLS handshake is not permission to perform a business action.
- Keep the real gateway/deployment topology unresolved until it is confirmed. If any intermediary terminates TLS, document that it can access plaintext and establish a separate authenticated, authorized hop; do not describe that as end-to-end TLS.

## 2. Request authorization

Every state-changing request must be checked against a server-side policy using at least:

- authenticated principal and tenant/workspace from trusted server context;
- operation/action and target resource;
- requested amount or impact where relevant;
- resource ownership and current state;
- policy version and any required approval state;
- request expiry and idempotency state.

Use deny-by-default authorization. Check authorization on every request, including retries and resumed TLS connections. Do not treat a prior successful handshake, session ticket, client-provided role, or possession of an idempotency key as authorization.

For high-impact actions, separate the requester from the approver and persist the approval decision, approver identity, policy version, scope, and expiry. Enforce limits server-side immediately before committing the action to prevent time-of-check/time-of-use gaps.

## 3. Replay protection and idempotency

For each mutating operation, require a client-generated idempotency key with sufficient entropy and a bounded request lifetime. The server must:

1. Scope the key to the authenticated principal/tenant and operation (and, where appropriate, the target resource).
2. Compute and store a canonical request digest alongside the key. Canonicalization must be versioned and unambiguous.
3. Atomically reserve the key before executing the side effect.
4. Return the original recorded outcome for a retry with the same key and same digest.
5. Reject reuse of the same key with a different digest.
6. Persist a durable state machine (for example: pending, committed, failed-retryable, failed-final) with bounded retention and defined recovery behavior.
7. Coordinate the idempotency record and external side effect using a transactional outbox, provider idempotency support, or reconciliation process. A database row alone cannot guarantee exactly-once behavior across an external payment/API boundary.

Where freshness matters, include a server-validated expiry and reject stale requests. A nonce without durable duplicate tracking does not prevent replay across processes or restarts. Define clock-skew tolerance and key-retention periods explicitly.

## 4. Response authentication and request binding

TLS authenticates and protects responses on the live connection, but applications may need stronger binding when responses are queued, stored, forwarded, or consumed by another service.

Every response to a consequential request should be bound to:
- request ID and idempotency key;
- authenticated caller/principal and tenant;
- operation and target resource;
- canonical request digest;
- outcome/status and canonical result digest;
- server/service identity;
- response creation time and schema/version.

The consumer must verify that the response corresponds to the outstanding request and expected service identity, and must reject mismatched, stale, or duplicate terminal outcomes. Persist the binding with the audit record.

Do not invent a bespoke signature or MAC scheme. If responses must be independently verifiable outside the TLS channel, specify a standard, reviewed signing format, key custody/rotation, algorithm identifiers, canonical serialization, and verification policy in a separate design and obtain cryptographic review before implementation.

## 5. Audit and sensitive-data handling

Record security-relevant decisions: authenticated principal, policy version, operation/resource identifiers, approval evidence, idempotency state transitions, response binding, and reason codes. Use tamper-evident access controls and retention policies appropriate to the deployment.

Never log private keys, session secrets, bearer credentials, full sensitive payloads, or unredacted certificate private material. Protect logs and idempotency records as sensitive application data. Define tenant isolation, access controls, retention, deletion, and incident response.

## 6. Required negative tests

Before a production decision, add tests that prove:
- unauthenticated and unknown principals are denied;
- a valid mTLS identity without the required permission is denied;
- tenant A cannot access tenant B resources;
- expired and malformed requests are rejected;
- duplicate requests with the same key/digest produce one side effect and a stable result;
- the same key with a different digest is rejected;
- concurrent duplicate submissions cannot both commit;
- process restart/retry recovers pending operations safely;
- downstream timeout/ambiguous outcome is reconciled without duplicate side effects;
- stale, mismatched, wrong-principal, wrong-operation, or wrong-request responses are rejected;
- approval requirements and limits cannot be bypassed by retries or resumed sessions.

## 7. 0-RTT policy

TLS 1.3 early data is replayable by design. Keep 0-RTT disabled for all state-changing, authenticated, privacy-sensitive, or otherwise consequential operations. Do not enable it merely because application idempotency exists. Any future 0-RTT use must be restricted to explicitly classified replay-safe reads, with a separate threat review and deployment-specific replay controls.

## 8. Acceptance gates

This design is not complete until the actual topology and trust boundaries are confirmed, principal mapping and authorization policy are specified, idempotency durability/recovery is designed for each side-effect boundary, response-binding requirements are agreed, negative tests pass, and independent security review findings are resolved. This document does not claim implementation, formal verification, or production readiness.


## 9. Durable idempotency record and recovery contract

The following is a storage-level contract to review before choosing a database or implementing a handler. It is illustrative, not a migration or executable schema.

### Uniqueness and record scope

A durable idempotency record should have a unique constraint over:

`(tenant_id, principal_id, operation_id, idempotency_key)`

Store at minimum:
- canonicalization version and cryptographic request digest;
- target/resource identity and operation version;
- state, created/updated/expiry timestamps;
- lease/owner token and lease expiry for work claims;
- terminal response status and result digest (and a protected result reference if the result must be replayed);
- downstream provider/reference ID and reconciliation status;
- policy version and authorization/approval evidence identifiers.

Never use the idempotency key as a bearer credential. Enforce tenant/principal scope from authenticated server context, not request-body fields. Protect records and stored results as sensitive data.

### State machine

Use explicit transitions, with compare-and-swap or row-version checks:

- `PENDING`: key and request digest reserved; no terminal outcome yet.
- `EXECUTING`: a worker owns a bounded lease and may attempt the downstream operation.
- `COMMITTED`: authoritative success recorded; retries return the stored outcome.
- `FAILED_FINAL`: definitive non-retryable failure recorded; retries return the same outcome.
- `UNKNOWN`: downstream outcome is ambiguous (timeout, lost response, process crash); do not blindly execute again.
- `RECONCILING`: a worker is querying the downstream provider or reconciling an outbox event.
- `FAILED_RETRYABLE`: retry is allowed only when the downstream contract proves the previous attempt did not commit, or when the same provider idempotency key makes retry safe.

A same-scope key with a different canonical request digest is a conflict, never a new operation. A same-digest retry observes the existing state: return the recorded terminal result, report pending/in-progress, or enter the defined reconciliation path. It must not create a second side effect.

### Transaction and external side-effect boundary

Within one database transaction:
1. Insert or lock the scoped idempotency record under the unique constraint.
2. Validate digest equality and current state.
3. Persist the business intent and an outbox event atomically.
4. Commit.

A worker consumes the outbox event using a lease/claim protocol. For an external provider, pass a stable provider-side idempotency key when supported and persist the provider reference. Record the provider result and transition the operation to a terminal state transactionally. If the provider lacks idempotency or status lookup, a timeout after submission is an ambiguous `UNKNOWN` outcome requiring manual or provider-specific reconciliation—not an automatic repeat.

This is at-least-once delivery with deduplication/reconciliation, not a universal exactly-once guarantee. Exactly-once effects cannot be assumed across an arbitrary external system and a local database without cooperation from that system.

### Crash and concurrency cases to test

- Two workers insert the same scoped key concurrently: the unique constraint yields one canonical record.
- Worker crashes after reservation but before submission: lease expiry allows safe recovery.
- Worker crashes after provider submission but before recording the result: mark/retain `UNKNOWN`; query provider or reuse provider idempotency key before any retry.
- Worker crashes after result persistence: retry returns the terminal stored result.
- Same key with altered digest: conflict, including during pending or reconciliation states.
- Authorization is re-evaluated on retry; revoked permission does not reveal protected stored results.
- Expired records follow an explicit retention/tombstone policy so key reuse cannot silently recreate a side effect inside the replay window.

### Decisions still required

Select the authoritative database and transaction model; define canonical request serialization; set key entropy, expiry, retention and clock-skew limits; choose provider idempotency/status APIs; specify lease recovery and operator escalation; define what result data may be retained; and test database failover, worker restart, concurrent requests, and ambiguous provider outcomes. These decisions depend on the actual application and gateway topology, which remains unconfirmed.

### Test-only response-binding model status

The experimental harness now contains a semantic response-binding verifier. It compares a response against the outstanding request's request ID, principal/tenant, operation, resource, and request digest; checks the expected service identity and a bounded response timestamp; accepts only terminal `committed` or `rejected` statuses; and rejects a second terminal outcome for the same request ID within that verifier instance.

This is deliberately narrower than cryptographic response authentication:

- The service identity is an expected string supplied by the caller; this model does not establish that identity cryptographically.
- The result digest is carried as metadata but is not independently recomputed or authenticated by this verifier.
- The duplicate-outcome set is in-memory and process-local; it is not durable across restart or shared across consumers.
- Timestamp checks depend on a trusted clock and do not replace request expiry, durable replay state, or a signed timestamp.
- No signature, MAC, canonical wire encoding, key custody, or independent verification is implemented.

The tests exercise correct binding and rejection of wrong request IDs, principals/tenants, operations, resources, request digests, service identities, stale/future timestamps, nonterminal statuses, and duplicate terminal outcomes. Passing these tests establishes only the behavior of this test model. Before production use, define the response envelope and canonical serialization, select a standard reviewed signature format if out-of-channel verification is required, bind keys to service identities, persist replay/terminal state where needed, and obtain independent cryptographic review.

## Certificate-validation test expansion

The TLS harness now adds a negative case where the client trusts a server certificate's issuer but requests `localhost` while the certificate SAN names a different host. The client must reject the handshake. This demonstrates that trusting a certificate chain does not waive endpoint-name validation.

This remains a narrow test-harness check. It does not define production certificate issuance, identity-to-principal mapping, revocation, expiry policy, rotation overlap, or emergency revocation. Expiry and rotation require additional explicit tests and a deployment-specific trust lifecycle; they remain open acceptance gates.

The harness also includes a negative mTLS case for an expired client certificate that is otherwise explicitly present in the server's trust store. This exercises certificate validity-time rejection independently of the untrusted-issuer case. It does not establish a production certificate lifetime, clock-synchronization, revocation, or renewal policy.

### Trust-anchor rotation test coverage

The mTLS harness now exercises a trust-store replacement scenario using independent ephemeral client identities: after the verifier is configured to trust only the replacement identity, the replacement identity must complete mTLS and the retired identity must be rejected. This models replacement of the configured trust set, not a production CA hierarchy or live trust-store reload. It does not establish overlap-window policy, certificate revocation (CRL/OCSP), automated issuance/renewal, emergency disablement, distributed verifier propagation, or identity-to-principal mapping. Those remain deployment-specific design and review gates.

The harness also tests a configured overlap snapshot in which both the old and replacement client trust anchors are accepted. Combined with the replacement-only test, this checks the intended sequence at the verifier-configuration level: old and new accepted during overlap, then only new accepted after removal of the old anchor. It does not test live verifier reload, propagation timing across replicas, automated rotation, or a production overlap duration.

### Emergency trust-set removal test

The harness adds a negative mTLS test in which a compromised client identity is removed from the configured trust-anchor set while a separate surviving identity remains trusted. The compromised identity must fail authentication. This models a verifier configuration update only; it is not a CRL/OCSP revocation test, does not measure live reload or propagation latency, and does not define emergency response procedures or production revocation semantics.

### Expired server certificate test

The harness now includes a negative TLS 1.3 case where the client explicitly trusts the server certificate's issuer, but the server leaf certificate is outside its validity period. The client must reject the handshake, and the server-side handshake must not complete. The test is named `tls13_hybrid_client_rejects_trusted_expired_server_certificate`.

GitHub Actions verified this test on commit `b5e1e093f93e2077b771edf7d4a8c1aa6a8f4080`: the dedicated test reported `1 passed; 0 failed`. On that same commit, the Rustls workflow completed successfully; the app-security suite reported 14 passed, the downgrade suite 2 passed, the mTLS suite 8 passed, and the session-resumption test passed.

This is a harness-level WebPKI validity-time check only. It does not define production certificate lifetime, trusted-clock requirements, revocation, automated renewal, trust-store reload, or distributed emergency response behavior.


## 10. Durable idempotency: transition invariants and crash-recovery acceptance (2026-12-11)

This section tightens the storage-level contract in Section 9. It is design guidance for review, not production implementation. The application owner must map these requirements to the actual database and each downstream provider before implementation.

### 10.1 Required invariants

1. **One scoped operation identity.** A unique database constraint enforces (tenant_id, principal_id, operation_id, idempotency_key). The authenticated tenant and principal come from trusted server context. A key is never an authorization credential.
2. **Immutable request binding.** The first successful reservation stores a versioned canonicalization identifier and request digest. Every retry must use the same operation version and digest; a mismatch is a conflict and must not mutate the existing operation.
3. **Atomic intent.** The business intent, idempotency reservation/state, and outbox event are committed in one local database transaction. Do not call an external provider inside that transaction.
4. **Fenced ownership.** Every worker claim uses a monotonically increasing generation/fencing token (or equivalent compare-and-swap version) in addition to a bounded lease. A worker whose lease expired cannot commit a result after a newer worker has taken ownership.
5. **No blind retry after ambiguity.** Once a downstream request may have been sent, timeout, connection loss, worker crash, or lost provider response moves the operation to UNKNOWN unless the provider's contract proves non-execution. UNKNOWN must be reconciled or retried with the same provider-side idempotency key where that provider guarantees deduplication.
6. **Terminal immutability.** COMMITTED and FAILED_FINAL are immutable outcomes for that scoped key and digest. Corrections require a new, explicitly authorized business operation; never overwrite a terminal outcome as a retry.
7. **Reauthorize before disclosure or action.** Every retry/reconciliation path re-evaluates current authorization before returning a protected stored result or initiating a new side effect. Revoked access may deny disclosure without changing the historical operation outcome.
8. **Retention is part of replay security.** Expiry and deletion must not permit a previously used key to recreate the same side effect within the defined replay/business-risk window. Use tombstones or a documented retention bound where full result data must be deleted.
9. **No universal exactly-once claim.** The system provides durable deduplication and reconciliation only to the extent supported by local transactions and downstream provider contracts.

### 10.2 Allowed transition model

The implementation must enforce transitions with transactional compare-and-swap/version checks. The following is the intended state graph; a transition not listed is rejected and audited.

| From | To | Required condition |
|---|---|---|
| Absent | PENDING | Unique scoped key reserved; request digest and intent stored |
| PENDING | EXECUTING | Worker obtains lease and new fencing generation |
| PENDING | FAILED_FINAL | Definitive validation/policy failure before any side effect is submitted |
| EXECUTING | COMMITTED | Authoritative downstream success recorded |
| EXECUTING | FAILED_FINAL | Authoritative, definitive non-retryable failure recorded |
| EXECUTING | FAILED_RETRYABLE | Evidence proves no side effect occurred, or provider guarantees same-key retry safety |
| EXECUTING | UNKNOWN | Side effect may have been submitted but outcome cannot be established |
| UNKNOWN | RECONCILING | Reconciliation worker claims operation with a new fencing generation |
| RECONCILING | COMMITTED | Provider lookup or authoritative evidence confirms success |
| RECONCILING | FAILED_FINAL | Provider lookup or authoritative evidence confirms definitive failure |
| RECONCILING | FAILED_RETRYABLE | Provider confirms no effect, or provider idempotency contract makes same-key retry safe |
| FAILED_RETRYABLE | EXECUTING | Retry policy permits another attempt using the same stable provider idempotency key |
| Any nonterminal state | FAILED_FINAL | Only for a documented, authoritative terminal cancellation/denial that proves no later side effect can commit |

A lease timeout alone is not evidence that a downstream side effect did not happen. It permits a new reconciliation owner, not a blind resubmission. A stale worker must be prevented from committing by its outdated fencing generation.

### 10.3 Provider capability classification

Before enabling an operation, classify its downstream dependency:

- **Class A — provider-enforced idempotency plus status lookup:** persist and reuse one stable provider key; reconcile by provider reference/key; test provider retention and scope semantics.
- **Class B — provider-enforced idempotency without status lookup:** retry only with the exact same provider key inside the documented provider deduplication window; after that window, escalate to a safe manual/provider-specific reconciliation path.
- **Class C — status lookup without provider idempotency:** query before any retry, and require a provider contract that makes the lookup authoritative and race-safe. If absence cannot prove non-execution, do not automatically retry.
- **Class D — neither idempotency nor authoritative status lookup:** ambiguous outcomes require manual reconciliation or a redesigned integration. Automatic retry is prohibited for consequential side effects.

Do not infer provider guarantees from an SDK method name or a successful happy-path test; record the provider's documented semantics, key scope, retention window, and failure behavior.

### 10.4 Required failure-injection matrix

For each operation and provider class, inject and verify:

1. Concurrent reservation attempts for the same scoped key: one durable record and one outbox intent.
2. Process termination before the local transaction commits: no visible partial reservation/intent.
3. Termination after commit but before outbox delivery: event is eventually delivered without creating a second intent.
4. Worker termination before provider submission: lease expires; a new fenced worker can safely claim.
5. Provider accepts request but response is lost: operation enters UNKNOWN; no blind second side effect.
6. Worker receives provider success but crashes before local commit: reconciliation discovers the same provider outcome; stale worker cannot overwrite newer state.
7. Lease expires while the original worker is paused: newer generation takes ownership; old generation's later write is rejected.
8. Provider returns definitive rejection: terminal or retryable state follows documented provider semantics.
9. Database failover/restart during every transition: uniqueness, state version, and outbox consistency remain intact.
10. Authorization is revoked between initial request and retry/result retrieval: no unauthorized action or protected result disclosure.
11. Same key with altered body, resource, operation version, tenant, or principal: reject without changing the original record.
12. Record expiry/deletion and delayed duplicate delivery: no key reuse that can recreate an effect within the defined replay window.

### 10.5 Required implementation evidence before production use

- Database schema/migrations with unique constraints, state version, lease/fencing generation, durable outbox, and retention/tombstone behavior.
- Transaction and isolation-level rationale, including database failover behavior.
- Per-provider capability record and provider idempotency key mapping/retention semantics.
- Crash/failure-injection tests for every matrix item, including multi-process workers and stale-owner fencing.
- Operational reconciliation queue, alerts, audit trail, manual escalation, and recovery runbook.
- Threat review of canonicalization, digest algorithm/version, key entropy, tenant isolation, sensitive result storage, and authorization rechecks.
- Independent review of the consequential-operation boundary and downstream semantics.

**Exit status: OPEN.** The current Rust harness's Mutex<HashMap> is only a single-process executable sketch. It has no database transaction, durable outbox, cross-process uniqueness, lease, fencing token, crash recovery, provider reconciliation, or external side-effect safety. Passing its unit tests does not close any production durability gate.

## 11. Deployment and persistence decision worksheet

**Status: OWNER INPUT REQUIRED.** This worksheet deliberately records decisions that cannot be inferred from the laboratory harness. Blank or unresolved entries are acceptance blockers for production design. Do not select a vendor, gateway mode, database, identity provider, or downstream retry policy by assumption.

### 11.1 Deployment topology and TLS boundary

| Required owner input | Decision / evidence |
|---|---|
| Actual ingress path from client to destination service, including CDN, load balancer, API gateway, service mesh and proxies | **OPEN — owner to supply topology diagram and product/configuration versions.** |
| Exact component that terminates the client TLS session | **OPEN — must identify process/service and trust owner.** |
| Whether the production path can pass TLS 1.3 opaquely to the destination | **OPEN — prove with representative end-to-end handshake and packet/path evidence.** |
| If any intermediary terminates TLS, which components can access plaintext and how each hop is authenticated and authorized | **OPEN — separate trust-boundary design required; do not label this end-to-end client-to-destination TLS.** |
| Supported client runtimes, TLS stacks, operating systems and hybrid-group capability | **OPEN — provide a compatibility matrix and minimum supported versions.** |
| Whether mTLS is mandatory on each hop and how client identity maps to an application principal | **OPEN — specify per hop and test identity binding.** |

### 11.2 Workload identity and trust operations

| Required owner input | Decision / evidence |
|---|---|
| Authoritative workload identity provider or explicitly selected alternative | **OPEN — provider not selected.** |
| Trust roots, allowed issuers, service-name/SAN rules and environment separation | **OPEN — document and test.** |
| Private-key generation, custody, access boundary and hardware protection requirements | **OPEN — threat-model and operational decision required.** |
| Issuance, renewal, expiry, rotation overlap and retirement policy | **OPEN — define measurable limits and automation owner.** |
| Revocation/emergency disablement mechanism and maximum propagation delay | **OPEN — include stale-cache, replica and provider-outage behavior.** |
| PQ certificate/signature migration strategy distinct from hybrid key agreement | **OPEN — do not infer PQ authentication from X25519MLKEM768.** |

### 11.3 Database and transaction requirements

| Required owner input | Decision / evidence |
|---|---|
| Authoritative datastore and supported deployment topology | **OPEN — no database selected.** |
| Transaction guarantees and isolation level available for reservation, business intent and outbox commit | **OPEN — provide vendor/version documentation and a concrete transaction design.** |
| Unique-constraint semantics for (tenant, principal, operation, idempotency key) under concurrent writers | **OPEN — prove with multi-connection and multi-process tests.** |
| Failover, replication lag, split-brain prevention, durability and acknowledged-commit semantics | **OPEN — document failure behavior and test it.** |
| Durable outbox storage, dispatch ownership, retry and poison-message handling | **OPEN — design required.** |
| Lease clock source, fencing generation storage, compare-and-swap semantics and stale-worker rejection | **OPEN — design and concurrency tests required.** |
| Idempotency-key entropy, canonical request format/version, digest algorithm, expiry, retention and tombstone policy | **OPEN — define from operation risk and replay window.** |
| Stored result sensitivity, encryption/access controls, retention and deletion obligations | **OPEN — data classification and retention decision required.** |

### 11.4 Downstream operation and provider contract

Complete one record for **each consequential operation and each downstream provider**; capabilities must not be generalized across providers or API endpoints.

| Required owner input | Decision / evidence |
|---|---|
| Business operation, resource, impact and authorization/approval policy | **OPEN — enumerate operation catalogue.** |
| Downstream provider, API/endpoint and version | **OPEN — identify exact integration.** |
| Provider idempotency support, key scope, deduplication retention and documented semantics | **OPEN — cite provider contract, not SDK naming.** |
| Authoritative status lookup or reconciliation API and its consistency/race guarantees | **OPEN — provide documented semantics and tests.** |
| Stable provider-key derivation and protection against cross-tenant/key collisions | **OPEN — design required.** |
| Provider timeout, rate limit, partial failure and ambiguous outcome behavior | **OPEN — define operation-specific handling.** |
| Manual reconciliation owner, escalation SLA, audit trail and recovery runbook | **OPEN — assign operational ownership.** |
| Capability class from Section 10.3 (A/B/C/D) and permitted retry behavior | **OPEN — classify only after evidence above.** |

### 11.5 Production design exit gate

Do not implement or enable consequential production operations until the owner has supplied and reviewed the topology, identity, database and per-provider inputs above. Then:

1. Convert each selected decision into a versioned architecture record with an accountable owner.
2. Build a representative integration test environment matching the actual gateway, identity and database deployment.
3. Execute Section 10.4 failure injection across multi-process workers, database failover and provider ambiguity.
4. Verify that no stale worker can commit, no ambiguous provider outcome is blindly retried, and authorization is rechecked before action/result disclosure.
5. Obtain independent cryptographic/protocol and application-security review of the resulting design and implementation.

**Exit status: OPEN — no production topology, database, identity provider or downstream provider has been confirmed in this record.** The reference TLS pass-through architecture remains a lab target only; it is not evidence of the deployed gateway path.

## 11.6 Owner confirmation: reference architecture (2026-12-11)

The project owner agrees that **opaque TLS pass-through is the AEGIS-PQ reference architecture**. This is an explicit reference-architecture decision, not confirmation of the actual production gateway's capabilities.

For the reference profile, the client and destination application service terminate one end-to-end TLS 1.3 session; intervening gateways route the encrypted connection without terminating it or seeing application plaintext. RFC 10024 X25519MLKEM768 remains the hybrid key-exchange profile to evaluate and assert in the pinned endpoint harness. A TLS-terminating L7 gateway plus backend re-encryption is a different trust model and is not equivalent to end-to-end client-to-destination confidentiality.

**Deployment status remains OPEN:** the actual production gateway, ingress path, client TLS stacks, and pass-through compatibility have not been identified or tested. Before production approval, run an integration test through the real gateway and prove that TLS terminates only at the destination. If the real deployment requires L7 termination, stop and reopen the architecture assessment; do not silently substitute backend re-encryption.

This owner confirmation does not close identity/certificate lifecycle, detached-response authentication, durable idempotency/provider reconciliation, or independent cryptographic/protocol review. It does not authorize production implementation, merging, or production security claims.

## 11.7 Proposed first gateway candidate: HAProxy TCP mode (2026-12-11)

The first concrete pass-through gateway candidate is **HAProxy in Layer 4 `mode tcp`**, used as a single-destination byte-stream forwarder in the lab. This is a proposed test candidate only; it is not a production selection and has not yet been executed.

The reference configuration and validation plan are in [`haproxy/README.md`](haproxy/README.md). The intended topology is client → HAProxy TCP listener → destination Rustls TLS server. HAProxy must not be configured with frontend TLS termination, backend TLS re-encryption, HTTP mode, or a frontend certificate/private key. The TLS server certificate and private key remain at the destination endpoint.

The initial experiment intentionally gives up HTTP path routing, WAF inspection, header rewriting, and gateway visibility into HTTP application semantics. A TCP-level health check is only backend reachability, not proof of a valid TLS handshake or application health.

**Acceptance remains OPEN:** pin the HAProxy release and image/binary digest; run the hybrid TLS harness through it; assert TLS 1.3 and X25519MLKEM768 at the endpoints; validate certificate identity; capture traffic on both sides; execute negative tests; and retain logs plus immutable CI evidence. No result is claimed by adding the template. Production platform, HAProxy operations, service discovery, HA/failover, and actual gateway compatibility remain unconfirmed.
