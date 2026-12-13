# PostgreSQL agent-authority migration (experimental)

The PostgreSQL reference schema is an experimental DDL artifact, not yet connected to a production application service. The `postgresql-contract` job in `.github/workflows/ci.yml` applies migrations `0001`–`0010` in order across its disposable PostgreSQL 16 databases and exercises the base schema, tenant isolation, durable execution, provider ledger, verifier-profile allocation, model-policy registry, and certificate-identity immutability contracts. This CI coverage is not a production deployment.

## Baseline

- Minimum syntax target: PostgreSQL 14+.
- Schema namespace: `aegis_authority`.
- Transactional DDL: the migration is wrapped in `BEGIN` / `COMMIT`.
- Timestamps use `timestamptz`; defaults use database `clock_timestamp()`.
- Opaque identifiers are supplied by the application; this migration does not require an extension.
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
10. `0010_workload_certificate_identity_immutable.sql` — database-enforced immutability of certificate identity, issuer/workload parent references, SAN, fingerprint, serial and certificate validity bounds. Operational registration windows remain lifecycle-mutable. Certificate rotation must create a new row.\n11. `0011_tenant_control_plane.sql` — initial tenant, external principal, membership, tenant-scoped role/permission assignment and append-only control-plane audit registries with forced tenant RLS.

The executable contract scripts are `../tests/postgresql_migration_smoke.sh`, `../tests/postgresql_verifier_profile_allocation.sh`, `../tests/postgresql_model_policy_smoke.sh`, `../tests/postgresql_certificate_identity_contract.sh`, and `../tests/postgresql_tenant_control_plane.sh`. The CI workflow is `../../../../.github/workflows/ci.yml`.

## Tables

- `agents`: tenant-scoped identity, lifecycle, environment and optimistic row version.
- `agent_invocation_bindings`: explicit permission for an authenticated principal to invoke an agent in an environment.
- `tool_grants`: exact tool, operation, schema, side-effect, resource-scope and validity grant.
- `agent_audit_events`: correlated allow/deny and administrative audit events.
- `tool_execution_intents` and `tool_execution_lease_events`: durable intent, idempotency and fenced worker-lease state.
- `tool_provider_attempts`: tenant-scoped provider key, request digest, account scope, API version, retry deadline and provider reference. The first adapter is restricted to Stripe test mode and PaymentIntents.
- `tool_provider_observations`: append-only response/webhook/reconciliation evidence with tenant-scoped webhook event deduplication.

Composite tenant-aware foreign keys are used for every agent-owned record. The schema deliberately does not accept tenant or actor identity from model output.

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

This migration does not implement authentication middleware, agent credential issuance, caller-to-agent policy evaluation, tool execution, rate limiting, approval verification, durable idempotency/outbox, tamper-evident external audit retention, or production secrets management. The append-only trigger blocks ordinary row UPDATE/DELETE, but database owners/superusers can alter triggers or privileges; external audit protection and administrative separation remain deployment responsibilities.

No production readiness, security certification, defence accreditation, or dual-database support is implied.


## Tenant control-plane foundation (0011)

The initial product control-plane schema lives in the separate `aegis_control_plane` namespace. It records tenant lifecycle, external OIDC issuer/subject identities, tenant memberships, tenant-scoped roles, permission assignments and append-only audit events. Tenant-owned tables use forced RLS against the transaction/session setting `aegis.tenant_id`; a missing setting returns no tenant rows. Composite foreign keys prevent assigning a role from one tenant to a membership in another.

This is a persistence foundation only. It does not validate OIDC tokens, authenticate users, provision tenants securely, implement an API, evaluate effective permissions in application code, or provide break-glass/admin workflows. The service must derive issuer, subject and tenant context from verified authentication and authorized membership state, set tenant context transaction-locally, and use a non-owner runtime role without `BYPASSRLS`. Tenant bootstrap requires a separately reviewed privileged provisioning path. The audit trigger blocks ordinary UPDATE/DELETE; it is not tamper-proof against database owners/superusers and does not replace external immutable retention.
