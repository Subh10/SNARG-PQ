# PostgreSQL agent-authority migration (experimental)

The PostgreSQL reference schema is an experimental DDL artifact, not yet connected to a production application service. The `postgresql-contract` job in `.github/workflows/ci.yml` runs `postgresql_migration_smoke.sh`, which applies migrations `0001`–`0007` and `0011`–`0019` in order to a disposable PostgreSQL 16 database. The job separately applies migrations `0008`–`0010` and runs their verifier-profile allocation, model-policy registry, and certificate-identity immutability contracts. This remains an experimental smoke harness, not a canonical production migration registry or production deployment.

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
11. `0011_orchestration_audit_persistence.sql` — tenant-scoped workflow-version audit streams, database-assigned per-stream sequence numbers, serialized append transactions, idempotency keys, monotonic timestamps, RLS and immutable event rows.
12. `0012_connector_dispatch_idempotency_revocation.sql` — tenant-scoped dispatch-intent persistence, digest-bound idempotent replay, step-scoped revocation fences, and serialized dispatch/revocation transactions.
13. `0013_durable_connector_approvals.sql` — durable tenant-scoped approval requests and terminal decisions, self-approval prevention, and an approval-verifying dispatch-intent entry point.
14. `0014_connector_dispatch_outbox_leases.sql` — approval-gated dispatch enqueue, durable outbox rows, bounded worker leases, fencing generations, retry and completion contracts.\n15. `0015_tenant_membership_authority.sql` — isolated UUID-based human OIDC principal, tenant membership, tenant-scoped roles, exact permissions, version epochs, lifecycle constraints and append-only authority audit tables. It creates a dedicated NOLOGIN/NOSUPERUSER/NOBYPASSRLS owner and intentionally grants no application access.\n16. `0016_orchestration_audit_retention_and_legal_holds.sql` — one-year minimum audit retention baseline, tenant-scoped legal holds, and append-only hold lifecycle controls. It does not automatically archive or purge records.\n17. `0017_orchestration_audit_hash_chain.sql` — per-stream SHA-256 chaining, migration backfill, serialized append integration, and a tenant-context-checked verifier that detects altered events and sequence gaps.
18. `0018_oidc_login_transactions.sql` — short-lived, browser-bound, single-use OIDC login transaction storage through SECURITY DEFINER functions.
19. `0019_oidc_broker_role_and_function_ownership.sql` — forward-only transfer of OIDC table/function ownership to the non-login authority owner, pinned SECURITY DEFINER search paths, and exact EXECUTE grants to the broker capability role.

The executable contract scripts are `../tests/postgresql_migration_smoke.sh`, `../tests/postgresql_verifier_profile_allocation.sh`, `../tests/postgresql_model_policy_smoke.sh`, and `../tests/postgresql_certificate_identity_contract.sh`. The CI workflow is `../../../../.github/workflows/ci.yml`.

## Tables

- `agents`: tenant-scoped identity, lifecycle, environment and optimistic row version.
- `agent_invocation_bindings`: explicit permission for an authenticated principal to invoke an agent in an environment.
- `tool_grants`: exact tool, operation, schema, side-effect, resource-scope and validity grant.
- `agent_audit_events`: correlated allow/deny and administrative audit events.
- `tool_execution_intents` and `tool_execution_lease_events`: durable intent, idempotency and fenced worker-lease state.
- `tool_provider_attempts`: tenant-scoped provider key, request digest, account scope, API version, retry deadline and provider reference. The first adapter is restricted to Stripe test mode and PaymentIntents.
- `tool_provider_observations`: append-only response/webhook/reconciliation evidence with tenant-scoped webhook event deduplication.
- `orchestration_audit_streams` and `orchestration_audit_events`: tenant- and workflow-version-scoped audit history with database-assigned sequence numbers, row-locked append ordering, per-stream idempotency, monotonic timestamps, RLS, update/delete rejection, and a SHA-256 hash chain (`previous_hash`, `event_hash`) verified by `verify_orchestration_audit_stream(...)`.

Composite tenant-aware foreign keys are used for every agent-owned record. The schema deliberately does not accept tenant or actor identity from model output.

## Orchestration audit append contract

Migration 0011 exposes `aegis_authority.append_orchestration_audit_event(...)`. The caller must set `aegis.tenant_id` transaction-locally from verified authentication context and pass the same tenant ID. The function locks the stream row, assigns the next sequence and database timestamp, guarantees strictly increasing timestamps (advancing by one microsecond if the database clock has not advanced), inserts the event, and advances the stream cursor in the same transaction. A unique idempotency key is scoped to tenant, workflow ID and workflow version. Approval events require a step ID; workflow-planned and dry-run-completed events forbid one.

Grant the runtime role schema usage, SELECT on the stream/event tables as needed for reads, and EXECUTE on the append function. The function is SECURITY DEFINER with a fixed search path, checks the transaction-local tenant context, and is the only intended write path. Do not grant runtime INSERT/UPDATE on either table, DELETE, TRUNCATE, or ownership. The migration revokes function execution from PUBLIC; explicitly grant EXECUTE to the deployment's runtime role. The migration does not create application roles because deployment role names are installation-specific.

This is durable PostgreSQL persistence with an in-database SHA-256 hash chain, not tamper-proof or externally anchored storage. The verifier detects changed event content, missing/reordered sequence positions, and broken links when the chain is checked against its trusted start. For stronger evidence, periodically export signed stream-head checkpoints to independently administered immutable/WORM storage; a database owner or superuser could otherwise rewrite every event and recompute the chain. A database owner or superuser can alter triggers, functions, policies, and data. The function persists only normalized audit metadata; it does not validate the application workflow definition or approval state, authenticate actors, or execute workflows. The caller remains responsible for trusted actor identity, workflow validation, and atomic coupling with the application action being audited.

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


## Connector dispatch persistence and revocation fence

Migration 0012 adds `connector_dispatch_intents` and
`connector_dispatch_revocations`. The dispatch table stores only normalized
metadata and a 32-byte request digest; it never stores request bodies or
credentials. Idempotency keys are unique within a tenant. Replaying the same
key and matching workflow/step/connector/digest returns `replayed`; reusing
the key for a different request is rejected.

The revocation function records a one-way revocation for an exact
tenant/workflow/version/step scope. Dispatch preparation and revocation acquire
the same transaction-scoped PostgreSQL advisory lock for that scope. A dispatch
that obtains the lock after a committed revocation is rejected. This defines
the database linearization point for this persisted fence; a dispatch that
linearizes first may already have an intent recorded before a later revocation.

Grant the runtime role SELECT as required and EXECUTE on
`record_connector_dispatch_intent(...)` and
`revoke_connector_dispatch_scope(...)`. Do not grant direct INSERT, UPDATE,
DELETE, TRUNCATE, or table ownership. Both tables enforce tenant RLS and the
functions verify transaction-local `aegis.tenant_id`.

Important boundary: this is durable intent/idempotency and a revocation fence,
not a connector executor. The caller must still authenticate tenant and actor
identity, verify the durable approval record and its exact workflow/step
binding before calling the function, and ensure that approval revocation is
atomically reflected in this revocation fence. The migration does not itself
persist or authenticate approvals, load credentials, invoke connectors, or
atomically couple an external side effect to the intent. An external executor
must re-check state immediately before side effects and use an outbox/lease
protocol for crash recovery.


## Durable connector approval contract

Migration 0013 persists one approval request per tenant/workflow-version/step.
Request creation is idempotent; a request can receive one terminal approved or
rejected decision. Decisions are bound to the exact approver, reason and
idempotency key, and requester self-approval is rejected. The
`record_approved_connector_dispatch_intent(...)` function verifies the exact
approved tuple before delegating to the existing dispatch-intent/revocation
fence. Runtime roles should receive EXECUTE on the request, decision and
approved-dispatch functions, plus SELECT as required; do not grant direct
writes to the approval table.

The decision function requires the approver identifier to equal PostgreSQL
`session_user`, the authenticated database login principal; a caller-supplied
label cannot impersonate another principal. Deployments must map each human
approver to a distinct authenticated database principal (or use an
identity-aware database connection broker). This does not independently prove
enterprise role authorization; the application/identity provider must still
authorize the principal for the approval. This remains metadata and intent
persistence only: it does not invoke connectors or atomically couple an
external side effect. Approval state is terminal in this initial contract;
changing a decision requires a new workflow version/request. Revocation remains
the separate one-way dispatch fence from migration 0012.


## Durable connector dispatch outbox and worker leases

Migration 0014 adds a tenant-scoped outbox row for each approved dispatch intent.
The enqueue function verifies the persisted approval through migration 0013,
creates/replays the migration-0012 dispatch intent, and inserts the outbox row
in the same PostgreSQL transaction. The outbox contains only execution metadata;
the connector request body and credentials are not stored there.

Workers claim ready rows with `FOR UPDATE SKIP LOCKED`. Each claim increments
a monotonically increasing lease generation and rotates a random lease token.
Expired leases can be reclaimed; completion and retry require the current token,
generation, and an unexpired lease. Attempts are bounded and exhausted work
moves to a dead-letter state. Runtime roles should receive EXECUTE only on the
enqueue/claim/complete/retry functions and SELECT as operationally required;
do not grant direct table writes.

This is a durable scheduling and fencing primitive, not an at-least-once
delivery guarantee to an external system and not exactly-once side effects.
A worker may crash after an external side effect but before completion; connector
adapters must use downstream idempotency keys and reconcile uncertain outcomes.
No concrete connector, payload resolver, secret loader, network client,
distributed scheduler, alerting, or dead-letter operator workflow is included.
The claim function requires the worker identifier to equal PostgreSQL
`session_user`, the authenticated database login principal. Deployments must
use distinct authenticated database principals for worker identities; a
shared database login collapses worker identity to that shared principal. A
database administrator can still alter this state.


## Trusted tenant membership authority (migration 0015)

Migration 0015 creates a separate UUID-based authority model for the first Keycloak OIDC human profile. Principal identity is the immutable `(identity_kind, issuer, subject)` tuple; email, groups, request tenant IDs and mutable profile attributes are not authority. Membership-role assignment is constrained by composite tenant-aware foreign keys, and operation permissions are exact catalog scopes.

Tenant authorization epochs advance transactionally for membership, principal-state, role, role-permission, membership-role and permission-retirement changes. Membership-local versions advance when membership status or expiry changes. Closed tenants, disabled principals, and revoked/expired memberships are terminal in this initial lifecycle profile. Authority tables are owned by `snarg_authority_owner` (`NOLOGIN`, `NOSUPERUSER`, `NOBYPASSRLS`); PUBLIC receives no table or trigger-function privileges. No runtime or broker grants are issued by this migration: a later reviewed broker/provisioning integration must define distinct least-privilege roles and controlled write paths.

The smoke script runs `tests/tenant_authority_schema_contract.sql` after migration 0015. These checks cover epoch invalidation, same-tenant role binding, immutable OIDC identity, terminal revocation/closure, append-only audit and owner-role attributes. They are disposable-database contract tests, not live production authorization or revocation-race assurance.

Migration 0015 does **not** convert legacy caller-settable `aegis.tenant_id` policies, grant broker access, implement OIDC validation, sign assertions, or wire the PostgreSQL verifier to the authority epoch. Do not use this schema for production access until those components and non-owner adversarial tests are complete.


## Migration 0018 — OIDC login transaction storage

`0018_oidc_login_transactions.sql` adds short-lived pre-authentication login
transactions. It stores SHA-256 hashes of the OIDC state and browser-binding
token, plus an application-encrypted payload containing the nonce and PKCE
verifier. The AEAD key must be held outside PostgreSQL in a KMS or secret
manager; plaintext nonce/verifier values must never be persisted.

The callback path must call `consume_oidc_login_transaction` with the
state-hash and browser-binding hash. Its conditional UPDATE atomically marks
the transaction consumed and returns the encrypted payload to exactly one
concurrent callback. A missing row means invalid state, wrong browser binding,
expiry, or replay; callers must not distinguish these cases to the browser.

The application must enforce a maximum ten-minute TTL, use authenticated
encryption with associated data binding the schema/version and transaction
purpose, and only decrypt after successful atomic consumption. Expired-row
cleanup is operational housekeeping and must never be used as the replay
control. This migration does not implement AEAD encryption, browser cookie
issuance, authorization-code exchange, ID-token validation, or production
session management.
