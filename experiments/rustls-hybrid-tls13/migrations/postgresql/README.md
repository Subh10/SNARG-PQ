# PostgreSQL agent-authority migration (experimental)

The PostgreSQL reference schema is an experimental DDL artifact, not yet connected to a production application service. The `postgresql-contract` job in `.github/workflows/ci.yml` applies migrations `0001`–`0015` in order across its disposable PostgreSQL 16 database and exercises the base schema, tenant identity, active telemetry event store, tenant isolation, durable execution, provider ledger, verifier-profile allocation, model-policy registry, and certificate-identity immutability contracts. This CI coverage is not a production deployment.

## Baseline

- Minimum syntax target: PostgreSQL 14+.
- Schema namespace: `aegis_authority`.
- Transactional DDL: the migration is wrapped in `BEGIN` / `COMMIT`.
- Timestamps use `timestamptz`; defaults use database `clock_timestamp()`.
- Opaque identifiers are supplied by the application. Migration 0009 requires PostgreSQL's `pgcrypto` extension for database-enforced SHA-256 verification of canonical JSONB policy documents; the migration creates it in the `public` schema if absent and fails clearly if an existing installation is located elsewhere. The migration role must therefore be permitted to install the trusted extension in `public` (or an administrator must pre-install it there).
- Budget limits are integer minor units paired with a three-letter currency code. The application must validate currency codes against its supported-currency registry.
- `resource_scope` and `constraints` are JSONB objects only. The service must validate them against versioned schemas and evaluate them with typed policy code; they must never be converted into SQL or treated as authorization by themselves.

## Migration order

1. `0001_agent_authority.sql` — persistent agent registry, invocation bindings, grants and audit events.
2. `0002_durable_tool_execution.sql` — durable execution intents and lease-event history.
3. `0003_tenant_row_level_security.sql` — forced tenant row-level security for the authority and execution tables.
4. `0004_provider_attempt_ledger.sql` — Stripe **test-mode only** provider-attempt identity and append-only provider observations. It is deliberately applied after the execution tables and RLS baseline.
5. `0005_workload_identity_registry.sql` — tenant-scoped issuer, workload, certificate and append-only lifecycle audit registry.
6. `0006_workload_verifier_profiles.sql` — versioned verifier trust profiles.
7. `0007_verifier_profile_immutable_lifecycle.sql` — immutable verifier profile trust configuration and one-way lifecycle.
8. `0008_verifier_profile_version_reservations.sql` — durable profile-version reservations.
9. `0009_agent_model_policy_registry.sql` — tenant-scoped model-policy identities, immutable revisions, agent bindings, append-only audit, and row-level security. It does not enable runtime policy enforcement or backfill legacy policy IDs.
10. `0010_workload_certificate_identity_immutable.sql` — database-enforced immutability of certificate identity, issuer/workload parent references, SAN, fingerprint, serial and certificate validity bounds. Operational registration windows remain lifecycle-mutable. Certificate rotation must create a new row.
11. `0011_trusted_tenant_database_identity.sql` — replaces GUC-based RLS with a protected mapping from authenticated PostgreSQL `session_user` to tenant identity across all tenant-owned tables.
12. `0012_active_telemetry_ingestion.sql` — adds tenant-scoped append-only telemetry events and a transactional outbox using the authenticated-session RLS resolver.
13. `0013_tenant_detection_and_alerts.sql` — adds bounded deterministic event rules, tenant-scoped alerts, event-linked evidence, and an invoker-rights evaluator using the same trusted RLS resolver.
14. `0014_tenant_investigation_cases.sql` — adds tenant-scoped investigation cases, composite-FK alert evidence links, append-only analyst activity, and a metadata-only SECURITY INVOKER investigation packet builder. See [`docs/INVESTIGATION_EVIDENCE_CONTRACT.md`](../../../../docs/INVESTIGATION_EVIDENCE_CONTRACT.md) for the M4 trust boundary and AI/response limitations.
15. `0015_guarded_playbook_foundation.sql` — adds immutable tenant-scoped playbook versions, guarded run requests, exact proposal-to-definition binding, and append-only two-person approval evidence. It deliberately does not execute actions. See [`docs/GUARDED_PLAYBOOK_EVIDENCE_CONTRACT.md`](../../../../docs/GUARDED_PLAYBOOK_EVIDENCE_CONTRACT.md).
16. `0025_authenticated_telemetry_producers.sql` — adds the tenant-scoped producer credential-digest registry and event-type grants for M22. Runtime roles can authenticate producers but cannot provision, rotate, or revoke credentials.

The executable contract scripts include `../tests/postgresql_trusted_tenant_identity.sh` and `../tests/postgresql_active_telemetry.sh`, `../tests/postgresql_detection_contract.sh`, `../tests/postgresql_investigation_contract.sh`, alongside the migration, verifier-profile, and certificate-identity contracts. M5 adds `../tests/postgresql_guarded_playbook_contract.sh`. The CI workflow is `../../../../.github/workflows/ci.yml`.

## Tables

- `agents`: tenant-scoped identity, lifecycle, environment and optimistic row version.
- `agent_invocation_bindings`: explicit permission for an authenticated principal to invoke an agent in an environment.
- `tool_grants`: exact tool, operation, schema, side-effect, resource-scope and validity grant.
- `agent_audit_events`: correlated allow/deny and administrative audit events.
- `tool_execution_intents` and `tool_execution_lease_events`: durable intent, idempotency and fenced worker-lease state.
- `tool_provider_attempts`: tenant-scoped provider key, request digest, account scope, API version, retry deadline and provider reference. The first adapter is restricted to Stripe test mode and PaymentIntents.
- `tool_provider_observations`: append-only response/webhook/reconciliation evidence with tenant-scoped webhook event deduplication.

Composite tenant-aware foreign keys are used for every agent-owned record. The schema deliberately does not accept tenant or actor identity from model output.

## Trusted tenant database identity (migration 0011)

Migration `0011` replaces every earlier `tenant_isolation` policy with a policy backed by `aegis_authority.current_tenant_id()`. The resolver is `SECURITY DEFINER`, has a pinned search path, is owned by a dedicated `NOLOGIN` / `NOBYPASSRLS` role, and reads a protected `tenant_database_role_map`. Runtime roles receive neither mapping-table access nor ownership/DDL privileges. The resolver keys exclusively on PostgreSQL `session_user`, so `SET ROLE` to a shared `NOLOGIN` runtime role does not change tenant identity. Unmapped or disabled login roles resolve to NULL and RLS fails closed.

Provision one distinct PostgreSQL LOGIN role per tenant and insert its role name and tenant ID into `tenant_database_role_map` using a deployment/security-admin connection. Tenant login roles may be granted membership in a shared `NOLOGIN` runtime role; do not share a LOGIN credential across tenants. Rotate/revoke tenant credentials and drain matching pooled connections when access is withdrawn. The migration requires a deployment role with permission to create/alter roles and tables; run it through privileged deployment automation, not the application runtime.

The `snarg.tenant_id` custom GUC remains only as transitional application context for legacy routines and diagnostics. It is caller-settable and is not consulted by the final RLS policies. It must never be treated as authenticated tenant identity. Actor-subject context GUCs are likewise not authentication evidence.

## Tenant identity security warning

Migration `0003` establishes the initial GUC-based RLS policy only so the historical migration chain remains reproducible. Migration `0011` replaces those policies across all tenant-owned tables with the trusted `session_user` resolver described above. The pre-0011 smoke tests validate the historical migration mechanics; the post-0011 adversarial contract verifies that changing `snarg.tenant_id` cannot change the authenticated tenant. Do not use the schema as a production multi-tenant boundary until CI passes on the final migration chain and the service uses tenant-specific database credentials or an equivalently trusted database identity gateway.

## Deployment requirements before use

1. Apply through a versioned migration runner in a disposable PostgreSQL 14+ test database first; inspect the actual server version and migration plan.
2. Create a dedicated schema/table owner and a separate runtime role. Do not run the service as the owner. Grant only the minimum required SELECT/INSERT/UPDATE privileges per table; do not grant runtime UPDATE/DELETE/TRUNCATE on audit events.
3. Restrict migration credentials to deployment automation. Protect backups, logs, and database administration paths.
4. Add application-level immutable grant versioning and lifecycle transition checks. The current DDL does not by itself enforce every state-machine rule in the design contract.
5. Define the authorization/revocation linearization point and implement it with database transactions/locking at the actual tool-dispatch boundary.
6. Add a migration rollback/forward-fix policy, retention policy, backup/restore tests, and tested failover configuration.
7. Run the shared behavioral suite with multiple independent connections/processes, including concurrent registration, revocation races, restart persistence, audit atomicity and database failure.
8. Implement and run a separate MySQL/InnoDB migration and the same behavioral suite before claiming MySQL support.

## Explicit limitations

This migration does not implement an HTTP listener, credential issuance/rotation workflow, a general JSON Schema registry, per-producer rate limiting, an outbox dispatcher/worker, streaming detection workers, alert routing, SIEM/SOAR integrations, tool execution, approval verification, tamper-evident external audit retention, or production secrets management. M22 adds a Rust service-layer ingestion API and producer registry, but deployment and operational gates remain. Migration 0014 also does not implement analyst identity/authorization middleware, a case lifecycle API, an LLM investigation service, or autonomous response. The append-only trigger blocks ordinary row UPDATE/DELETE, but database owners/superusers can alter triggers or privileges; external audit protection and administrative separation remain deployment responsibilities.

No production readiness, security certification, defence accreditation, or dual-database support is implied.

## Guarded playbook foundation (migration 0015)

Migration 0015 stores versioned playbook definitions, immutable run requests, and append-only approval evidence. Runtime playbook lifecycle is one-way (`draft → active → disabled`), run proposals must exactly match an active definition, and a distinct authenticated database login must approve/reject a request. Approval is not execution: no action executor or autonomous response path is included. See [`docs/GUARDED_PLAYBOOK_EVIDENCE_CONTRACT.md`](../../../../docs/GUARDED_PLAYBOOK_EVIDENCE_CONTRACT.md).
