# Tenant Isolation and Deployment Modes

**Status:** Architecture decision for the target platform; implementation and assurance gates remain open.
**Scope:** Hosted SaaS, dedicated single-tenant installations, and customer-controlled sovereign deployments.
**Decision:** Build one tenant-aware application and security architecture that supports all three deployment modes. Multi-tenant SaaS is the commercial foundation; dedicated and sovereign modes are deployment profiles, not separate products or weaker forks.

## 1. Deployment profiles

| Profile | Control plane and data plane | Intended use |
|---|---|---|
| Shared SaaS | AEGIS-PQ operates a shared control plane and logically isolated tenant data planes. | SMB and enterprise customers with approved SaaS residency and risk requirements. |
| Dedicated single-tenant | A customer receives an isolated deployment, database, key boundary, and optionally dedicated model inference. | Large enterprises and regulated environments requiring infrastructure isolation. |
| Sovereign customer-controlled | Customer operates AEGIS-PQ in its own cloud, private cloud, or on-premises environment; customer controls data location, keys, and model endpoints. | Government, defence, critical infrastructure, and customers with sovereignty constraints. |

All profiles use the same versioned APIs, authorization semantics, audit event contracts, policy model, and upgrade/security baseline. Deployment-specific configuration may strengthen controls; it must not silently weaken them.

## 2. Non-negotiable tenant boundary

1. Tenant identity is derived from verified server-side authentication and membership context. Never trust a tenant, organization, workspace, or principal identifier supplied only in a request body, URL, model output, tool argument, or job payload.
2. Every persisted business object, authorization decision, execution intent, audit event, connector installation, and asynchronous job is tenant-scoped.
3. Database relationships and uniqueness constraints include tenant identity where objects are tenant-owned. Application filters alone are not an isolation control. Add database-enforced row-level security or equivalent enforcement where compatible with the chosen access model, and test bypass paths.
4. Every agent invocation is bound to the verified tenant, principal, agent, grant version, operation, and resource scope. An LLM cannot select or elevate its tenant or authority.
5. No cross-tenant model context, prompt history, memory, retrieval index, cache entry, embedding, file, or tool result. Cache keys and retrieval filters must include the verified tenant boundary; authorization is rechecked after retrieval.
6. Secrets, connector credentials, encryption keys, signing keys, and key-encryption keys are tenant-scoped or isolated in a dedicated deployment. Never expose secret values to models.
7. Audit records are tenant-scoped, tamper-evident/append-only where required, and access-controlled independently from ordinary application data.
8. Billing, usage metering, quotas, rate limits, retention, and export controls are tenant-aware. No tenant may consume another tenant's quota or inspect its usage.
9. Object storage, backups, restore procedures, telemetry, support tooling, and incident-response access must preserve tenant boundaries. Support access is explicit, time-bounded, least-privilege, and audited.
10. Dedicated and sovereign deployments retain tenant identifiers internally—even with one customer tenant—so the same authorization and data contracts apply consistently.

## 3. Data and execution architecture

- PostgreSQL is the initial reference transactional store. MySQL/InnoDB remains a first-class target and must pass the same tenant-isolation and transaction-conformance suite before being advertised as supported.
- Qdrant, Milvus, Elasticsearch, and other search systems are derived indexes only. They are never sources of identity, permission, approval, or execution authority. Every result is re-authorized against the authoritative transactional store.
- The durable execution ledger and outbox carry server-derived tenant and principal context. Workers revalidate tenant, grant version, authorization, idempotency state, and execution fencing before dispatch and before disclosing results.
- External side effects remain disabled until provider-specific idempotency, fencing or an equivalent reviewed execution gateway, status reconciliation, and crash-recovery tests are demonstrated.
- Model routing is policy-controlled. No silent provider, region, or residency fallback is permitted. Sovereign mode can disable external model calls entirely and use customer-approved local/private inference.
- Shared SaaS may use shared compute only where tenant context, data paths, credentials, and resource limits are isolated. High-sensitivity customers can use dedicated data planes without changing the API contract.

## 4. Required verification suite

Before enabling shared SaaS production tenants, automate adversarial tests for:

- Cross-tenant read, update, delete, enumeration, and identifier-guessing attempts across every API and repository.
- Cross-tenant agent invocation, grant lookup, approval, execution intent, outbox delivery, worker claim, retry, reconciliation, and result disclosure.
- Model prompt/context, RAG retrieval, embedding, file access, cache, tool output, and conversation-memory isolation.
- Connector credential and secret retrieval, key selection, key rotation, and tenant-specific encryption boundaries.
- Audit log access, exports, billing, quotas, rate limits, retention, deletion, backup, and restore.
- Concurrent operations and failure paths, including worker crashes, lease expiry, stale fencing tokens, retries, and revocation during execution.
- Database-level enforcement with application filters deliberately bypassed wherever the database design claims to provide that protection.

Run the same conformance suite against PostgreSQL and MySQL implementations. Test dedicated and sovereign profiles for equivalent security behavior, configuration drift, upgrade safety, and disabled-egress operation.

## 5. Operational and sovereignty controls

Each deployment profile must explicitly define data residency, key ownership and custody, model-provider allowlists, outbound network policy, telemetry destinations, backup locations, retention/deletion, support access, incident response, software update provenance, and customer-controlled recovery. Shared SaaS must additionally enforce noisy-neighbor limits and per-tenant capacity controls.

Sovereign deployment is a deployment and control-ownership capability, not a certification. Do not claim classified readiness, defence certification, regulatory compliance, or procurement eligibility without the applicable independent assessment, authorization, and customer approval.

## 6. Delivery sequence and release gates

1. Implement tenant identity propagation and database-enforced tenant-scoped persistence in the reference PostgreSQL path.
2. Implement repository and worker boundaries with adversarial cross-tenant tests before enabling external execution.
3. Add model gateway, context/RAG, cache, connector, audit, and object-storage isolation.
4. Establish PostgreSQL/MySQL conformance.
5. Harden the shared SaaS control plane, observability, quotas, incident response, backup/restore, and penetration testing before onboarding production SaaS tenants.
6. Package dedicated single-tenant deployments using the same contracts and automated isolation suite.
7. Package sovereign customer-controlled deployments with configurable local inference, egress restrictions, customer key custody, and reproducible update mechanisms.

No deployment profile is production-ready solely because this document exists. Each profile requires its own threat model, operational evidence, and customer acceptance.
