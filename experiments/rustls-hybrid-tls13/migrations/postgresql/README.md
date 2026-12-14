# PostgreSQL agent-authority migration (experimental)

The PostgreSQL reference schema is an experimental DDL artifact, not yet connected to a production application service. The `postgresql-contract` job in `.github/workflows/ci.yml` applies migrations `0001`–`0010` in order across its disposable PostgreSQL 16 databases and exercises the base schema, tenant isolation, durable execution, provider ledger, verifier-profile allocation, model-policy registry, and certificate-identity immutability contracts. This CI coverage is not a production deployment.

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
11. `0011_orchestration_audit_persistence.sql` — tenant-scoped workflow-version audit streams, database-assigned per-stream sequence numbers, serialized append transactions, idempotency keys, monotonic timestamps, RLS and immutable event rows.\n12. `0012_orchestration_approval_persistence.sql` — durable tenant-scoped approval requests and terminal decisions, database-locked one-time decision transitions, requester self-approval rejection, atomic audit append, RLS and immutable decision records.

The executable contract scripts are `../tests/postgresql_migration_smoke.sh`, `../tests/postgresql_verifier_profile_allocation.sh`, `../tests/postgresql_model_policy_smoke.sh`, and `../tests/postgresql_certificate_identity_contract.sh`. The CI workflow is `../../../../.github/workflows/ci.yml`.

## Tables

- `agents`: tenant-scoped identity, lifecycle, environment and optimistic row version.
- `agent_invocation_bindings`: explicit permission for an authenticated principal to invoke an agent in an environment.
- `tool_grants`: exact tool, operation, schema, side-effect, resource-scope and validity grant.
- `agent_audit_events`: correlated allow/deny and administrative audit events.
- `tool_execution_intents` and `tool_execution_lease_events`: durable intent, idempotency and fenced worker-lease state.
- `tool_provider_attempts`: tenant-scoped provider key, request digest, account scope, API version, retry deadline and provider reference. The first adapter is restricted to Stripe test mode and PaymentIntents.
- `tool_provider_observations`: append-only response/webhook/reconciliation evidence with tenant-scoped webhook event deduplication.\n- `orchestration_audit_streams` and `orchestration_audit_events`: tenant- and workflow-version-scoped audit history with database-assigned sequence numbers, row-locked append ordering, per-stream idempotency, monotonic timestamps, RLS and update/delete rejection.\n- `orchestration_approval_requests` and `orchestration_approval_decisions`: one durable approval request per workflow-version step, a row-locked terminal decision, requester self-approval rejection, atomic audit event append, tenant RLS, and immutable decision rows.

Composite tenant-aware foreign keys are used for every agent-owned record. The schema deliberately does not accept tenant or actor identity from model output.

## Orchestration audit append contract

Migration 0011 exposes `aegis_authority.append_orchestration_audit_event(...)`. The caller must set `aegis.tenant_id` transaction-locally from verified authentication context and pass the same tenant ID. The function locks the stream row, assigns the next sequence and database timestamp, guarantees strictly increasing timestamps (advancing by one microsecond if the database clock has not advanced), inserts the event, and advances the stream cursor in the same transaction. A unique idempotency key is scoped to tenant, workflow ID and workflow version. Approval events require a step ID; workflow-planned and dry-run-completed events forbid one.

Grant the runtime role schema usage, SELECT on the stream/event tables as needed for reads, and EXECUTE on the append function. The function is SECURITY DEFINER with a fixed search path, checks the transaction-local tenant context, and is the only intended write path. Do not grant runtime INSERT/UPDATE on either table, DELETE, TRUNCATE, or ownership. The migration revokes function execution from PUBLIC; explicitly grant EXECUTE to the deployment's runtime role. The migration does not create application roles because deployment role names are installation-specific.

This is durable PostgreSQL persistence, not tamper-proof or externally anchored storage. A database owner or superuser can alter triggers, functions, policies, and data. The function persists only normalized audit metadata; it does not validate the application workflow definition or approval state, authenticate actors, or execute workflows. The caller remains responsible for trusted actor identity, workflow validation, and atomic coupling with the application action being audited.


## Orchestration approval persistence contract

Migration 0012 exposes `request_orchestration_approval(...)` and `decide_orchestration_approval(...)`. Both require a transaction-local `aegis.tenant_id` set from verified authentication context and reject a mismatched tenant argument. A request is unique for one tenant/workflow/version/step. The decision function locks that request row, permits exactly one terminal `approved` or `rejected` decision, rejects requester self-approval, records the decision with a database timestamp, and appends the corresponding audit event in the same transaction. If the audit append fails, the decision transaction rolls back.

Grant the runtime role SELECT on the approval request/decision tables as needed and EXECUTE on the two functions. Do not grant direct INSERT/UPDATE/DELETE/TRUNCATE or ownership on these tables. Approval decision rows reject UPDATE/DELETE. Request status is mutable only through the SECURITY DEFINER decision function; deployment must keep migration-owner and runtime credentials separate.

This persists approval metadata; it does not authenticate the actor, prove that the actor is authorized to approve a given workflow, validate that the step exists in an authoritative workflow registry, or authorize connector execution. The application must perform those checks against trusted workflow and identity state before invoking the functions and must revalidate approval at the connector dispatch boundary. A database owner/superuser can still alter schema objects or data.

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
