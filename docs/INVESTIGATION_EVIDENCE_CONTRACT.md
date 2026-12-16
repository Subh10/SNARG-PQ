# SNARG-PQ investigation evidence contract (M4)

## Purpose

Migration 0014 provides a tenant-isolated, analyst-controlled case and evidence foundation on top of M3 deterministic alerts. It is a database contract, not a production investigation service or autonomous SOC.

## Trust boundary

- Tenant identity is derived only from the protected PostgreSQL `session_user` resolver in `aegis_authority.current_tenant_id()`.
- The caller supplies a case UUID only. Tenant IDs supplied in JSON, model output, request bodies, or custom GUCs are not authentication evidence.
- All case, evidence-link, and activity tables use ENABLE + FORCE ROW LEVEL SECURITY.
- Composite tenant-aware foreign keys prevent a case from linking alert evidence belonging to another tenant.
- Database `session_user` populates creator, linker, and actor-role fields. Runtime column grants do not permit callers to override those fields.
- Case activity is append-only. Runtime receives SELECT/INSERT only; a trigger rejects UPDATE/DELETE if a privileged role later grants those operations.

## Investigation packet

`aegis_authority.build_investigation_packet(uuid)` is SECURITY INVOKER and uses a pinned search path. It returns case metadata and at most 100 linked evidence records, ordered newest first. Evidence fields are allowlisted: alert identity/severity/status/count, producer and event identifiers, event type/severity/time, and the SHA-256 payload digest.

Raw telemetry payloads, arbitrary producer strings, credentials, secrets, and model-generated content are excluded. The packet is evidence context, not an instruction to an AI system. Consumers must apply their own authorization, retention, and output validation.

## Analyst workflow

Cases support `open`, `in_review`, and `closed` states with low/medium/high/critical priority. Evidence is linked to an existing tenant-owned alert evidence row. Activity records capture case creation, status changes, evidence changes, and analyst notes as structured JSON metadata.

This migration does not supply analyst identity middleware, a dedicated lifecycle API, state-transition authorization rules, concurrent update control, retention automation, or external immutable audit storage. A database role name is not a substitute for a human analyst identity.

## AI and response boundary

No external LLM is called by M4. A future AI investigation summary must be advisory, bounded to the evidence packet, tied to evidence identifiers/digests and model/prompt provenance, schema-validated, and explicitly reviewed by an authorized human.

Models must not select tenants, generate or execute SQL, modify detection rules, authorize tools, close cases automatically, dispatch playbooks, or execute autonomous response. Those capabilities require separate milestones, policy enforcement, approval controls, and adversarial tests.

## Validation

The PostgreSQL contract verifies case creation, alert evidence linking, packet structure and payload exclusion, tenant A/B isolation, rejection of cross-tenant packet lookup, and runtime inability to mutate or delete activity rows. CI uses disposable PostgreSQL 16. Passing CI does not establish production readiness, MySQL support, external audit immutability, or security certification.
