# SNARG-PQ Investigation and Case Evidence Contract

**Status:** M4 tenant-isolated investigation foundation. This is a database-backed analyst workflow contract, not an AI SOC product or autonomous response system.

## Trust boundary

- Tenant identity is derived only from the protected PostgreSQL `session_user` resolver established by migration 0011.
- Case, evidence-link, and activity rows all enforce ENABLE + FORCE RLS using `aegis_authority.current_tenant_id()`.
- The investigation packet builder is SECURITY INVOKER. It accepts only a case UUID and relies on tenant RLS; a guessed UUID is not authority.
- Analyst activity is append-only for runtime roles. Database owners/superusers remain privileged and require separate operational controls.

## Data model

- `investigation_cases`: tenant-scoped case title, status, priority, assignment, and creator identity.
- `investigation_case_evidence`: links a case to existing tenant-scoped alert evidence using composite foreign keys.
- `investigation_case_activity`: append-only analyst/system activity with database-authenticated actor role and structured JSON details.

The initial workflow states are `open`, `in_review`, and `closed`. Runtime users can update case metadata; this migration does not yet implement a dedicated transition API or role-based analyst authorization. Activity insertion must be performed in the same application transaction as the corresponding case change.

## Investigation packet

`aegis_authority.build_investigation_packet(case_id)` returns case metadata and linked alert/event metadata: alert severity/status/count, producer and event identifiers, event type/severity/time, and the SHA-256 payload digest.

It deliberately excludes raw telemetry payloads, arbitrary producer text, credentials, secrets, model prompts, and model output. The packet is evidence input for a future provider-neutral investigation service; it is not itself an AI-generated conclusion.

## AI and response boundary

Any future LLM summary must be advisory, schema-validated, tied to the packet/evidence digest, and labeled with provider/model/version and prompt-template provenance. Human review must be explicit. Model output must never select a tenant, generate executable SQL, alter detection rules, close cases automatically, authorize tools, or trigger response actions.

This migration does not call an external model provider and does not implement an investigation copilot, streaming worker, alert notification, SIEM/SOAR integration, playbook executor, or autonomous response.

## M4 acceptance gates

- PostgreSQL migration 0014 applies after migrations 0001–0013.
- Forced tenant RLS protects cases, evidence links, and activity.
- Composite foreign keys prevent cross-tenant evidence attachment.
- Packet builder rejects cross-tenant case IDs and omits raw event payload.
- Runtime UPDATE/DELETE attempts against case activity are rejected by an append-only trigger.
- CI runs the migration and adversarial contract on PostgreSQL 16.

## Deployment limitations

This is a reference schema and contract test, not production deployment. A production service still needs authenticated analyst identity mapping, authorization for case assignment/status transitions, transactional activity writes, retention/export controls, concurrency tests, API-layer validation, operational monitoring, and external immutable audit retention.
