# SNARG-PQ PostgreSQL migrator

This package is a deployment-time executable, deliberately separate from
`snarg-pq-runtime`. The application runtime must never apply schema changes
during startup.

## Current implementation slice

The first candidate production migration creates the dedicated
`snarg_identity` schema and immutable trust-anchor scope/revision registry.
The second candidate migration adds digest-only, transaction-scoped Tenant
Assertion v1 challenge storage and protected issue/consume functions. The
third adds a SECURITY DEFINER verifier that resolves the registered key,
authenticates the exact payload bytes, binds all signed claims to independent
identity expectations and the issuing challenge, and consumes the challenge
only after successful verification. The identity objects are owned by `snarg_identity_owner`; the candidate
migrations do not grant privileges to runtime identities. All candidate
migrations are under review and are not authorized for production execution.

The challenge API binds issuer, audience, and exact operation scope; derives
backend PID and top-level `xid8` in PostgreSQL; requires READ COMMITTED; and
samples expiry after acquiring the challenge row lock. A deferred constraint
prevents committing a pending challenge. Issue, consume, and dependent work
must remain in one explicit transaction on one pinned backend. Rollback
removes the challenge; retry must issue fresh challenge material. Callers
must resolve and lock the trusted anchor before touching the challenge row,
preserving the approved trust-anchor -> challenge -> authority lock order.

The verifier returns only minimal verified identity/evidence fields; it never
returns public-key bytes or the raw nonce. It has no runtime grants.

The application runtime now has a transaction-bound adapter in
`services/snarg-pq-runtime/src/tenant_assertion.rs`. It generates nonce
material with the OS CSPRNG, persists only the digest through the PostgreSQL
issue function on the caller's existing transaction, decodes database-issued
microsecond timestamps/PID/xid8 exactly, and invokes the protected verifier on
that same transaction. It does not acquire another pool connection, commit,
or retry. The raw nonce remains in an opaque zeroizing challenge object until
the caller has handed it to the signer. The runtime adapter is not a grant:
production execution remains disabled until a separately reviewed deployment
role/privilege plan is approved. The provider-backed PG16/17 acceptance
harness grants the two functions only inside its disposable test database.
 The
migration test uses isolated parser/verifier contract stubs to validate SQL
ownership and privilege boundaries; the separate PG16/17 provider bootstrap
gate must validate the real native extension and operator installation path. The existing fixture migrations remain test-only
and are not embedded in this production migrator.

The executable embeds nine candidate migrations (0001–0009): four identity
migrations followed by the production tenant-authority schema (0005),
transaction-bound authorization API (0006), membership provisioning API
(0007), membership-role administration API (0008), and audit outbox exporter
claim/acknowledgement API (0009). All nine remain candidate migrations. Do not
run them against a production database until the complete set and its PG16/17
restricted-role acceptance tests have been reviewed and explicitly approved.

## Configuration

When the candidate migration set is approved for deployment:

- `SNARG_PQ_MIGRATOR_DATABASE_URL` is required and must identify the dedicated
  deployment migration identity. TLS certificate verification is mandatory
  (`verify-full`).
- `SNARG_PQ_MIGRATOR_STATEMENT_TIMEOUT_MS` defaults to 30000.
- `SNARG_PQ_MIGRATOR_OVERALL_TIMEOUT_SECS` defaults to 900.

The runner uses one PostgreSQL connection for the full SQLx migrator lifecycle,
so SQLx's session-level advisory lock remains attached to that connection.
A connection-local `statement_timeout` bounds blocking advisory-lock acquisition;
the overall Tokio deadline bounds the complete run. On deadline cancellation,
the connection is dropped, releasing its session-level lock.

SQLx's built-in migration ledger and checksum validation are retained. The
runner must not enable ignore-missing migrations or use no-transaction
migrations in the initial production baseline. Deployment artifact digest,
runner identity, deployment ID, target environment, and resulting migration
version belong in a separate deployment attestation—not custom ledger columns.

## Protected identity-owner prerequisite

The deployment bootstrap contract includes dedicated `snarg_identity_owner`
and `snarg_audit_exporter_fn_owner` roles in addition to
`snarg_control_owner` and `snarg_migration_ledger_owner`.

- `snarg_identity_owner` must be NOLOGIN, NOINHERIT, non-superuser, and have
  no database/role creation, replication, or BYPASSRLS attributes.
- The deployment migrator `snarg_control_migrator` must receive an explicit
  SET-only membership in `snarg_control_owner`, `snarg_identity_owner`, and
  `snarg_audit_exporter_fn_owner` (`INHERIT FALSE, SET TRUE, ADMIN FALSE`).
- Runtime roles must not be members of either owner role, the migrator, or
  the ledger owner.
- The migrator preflight validates these memberships and fails closed; it
  does not create roles, grant memberships, or repair an unsafe deployment.
- The privileged provider installation remains a separate bootstrap stage.
  The ordinary SQLx migrator must not install or upgrade the superuser-only
  PostgreSQL extension.

This is a prerequisite contract, not evidence that the production identity
schema, trust-anchor registry, challenge store, authority-consumable verified-
binding table, SECURITY DEFINER verifier, tenant-authority schema, or
transaction-bound authorization API has been deployed.

## Required validation before production use

Add PostgreSQL integration tests for clean install, idempotent rerun, checksum
drift, dirty/missing versions, transactional rollback and retry, concurrent
runner contention, lock timeout, cancellation/connection-drop lock release,
ledger/schema-owner privileges, and rejection of an incorrect migration role.
The role/ledger ownership split must be proven in PostgreSQL rather than assumed.

The candidate migration set is not production-ready until the required
restricted-role acceptance tests pass and the complete canonical migration
set receives explicit deployment approval.

### Bootstrap prerequisite for the first identity schema

The first migration executes `SET LOCAL ROLE snarg_identity_owner` before
creating the schema. PostgreSQL requires the effective role to have
`CREATE` on the current database for `CREATE SCHEMA`. The bootstrap
operator must therefore grant that privilege temporarily to
`snarg_identity_owner` for the initial schema-creation migration, then
revoke it immediately after successful creation. Do not leave database-level
`CREATE` on the identity owner or any runtime role. The PG16/17 integration
test models this temporary grant and verifies it is removed. Subsequent
migrations do not need the database-level grant once the schema exists.


## Production tenant authority schema (candidate migration 0005)

The executable now embeds five candidate migrations: four identity migrations and the production-authored `0005_production_tenant_authority_schema.sql`. Migration 0005 creates `snarg_control` under the pre-provisioned `snarg_control_owner` and establishes tenant, principal and membership lifecycle constraints; exact permission catalogue tables; transaction-correlated authorization decision evidence; actor-attributed membership-role grant metadata; and append-only audit plus transactional outbox foundations.

Migration 0005 deliberately does **not** implement epoch-bumping mutation triggers or authorization/provisioning SECURITY DEFINER APIs. The existing fixture epoch/catalogue triggers are not safe to promote because they do not enforce the canonical pre-lock order. No runtime role or PUBLIC receives table, sequence, schema, or function grants. Transaction-bound authorization, lock-enforcing APIs, controlled epoch mutation, audit export/checkpointing, and protected-operation enforcement remain separate gates.

Do not run any candidate migration against a production database until all migrations and their PG16/17 restricted-role acceptance tests have been reviewed and explicitly approved.


### Temporary database CREATE prerequisite for migration 0005

The first `snarg_control` schema creation uses `SET LOCAL ROLE snarg_control_owner`; PostgreSQL therefore requires that owner to hold `CREATE` on the current database at migration time. The deployment bootstrap must grant this privilege temporarily, apply the schema-creation migration, and revoke it immediately afterward. Do not retain database-level `CREATE` on the authority owner or any runtime identity. The restricted-migrator integration test models this temporary grant and verifies revocation.


## Transaction-bound tenant authorization API (candidate migration 0006)

Migration `0006_transaction_bound_tenant_authorization_api.sql` adds a per-membership version and an owner-controlled `authorize_current_operation_v1` SECURITY DEFINER entry point. It reads the identity binding only by the current PostgreSQL backend PID and top-level xid8, maps the verified actor class, and applies the canonical principal → tenant → membership → catalogue singleton → catalogue source → tenant authority-state lock order. It compares the signed membership version to the membership row (not the tenant-wide authorization epoch), checks exact `resource.action` scope and active role/permission grants, and writes an immutable decision whose audit/outbox records are emitted in the same transaction.

No runtime EXECUTE grant is issued. The API remains unavailable to application identities until PG16/17 restricted-role and adversarial acceptance, lock-order review, and protected-operation integration are complete. The decision API records a decision; it does not itself wrap or enforce a protected application operation.


## Transaction-bound membership provisioning API (candidate migration 0007)

Migration `0007_transaction_bound_membership_provisioning_api.sql` adds an
owner-controlled membership provisioning entry point. It derives the actor
and tenant only from the current verifier binding, requires the exact
`tenant.memberships.provision` operation scope and delegated permission,
locks actor and target principals in primary-key order before tenant and
membership rows, then locks the catalogue and tenant authority state. It
records the authorization decision and, on allow, creates the membership,
bumps the tenant authorization epoch, and emits audit/outbox evidence in the
same transaction.

The target principal must already exist and be active; the API does not create
principals or bootstrap a first administrator. The function has no PUBLIC or
runtime EXECUTE grant. Role grant/revocation, principal/tenant lifecycle APIs,
and restricted-role adversarial acceptance remain separate gates.


## Transaction-bound membership-role administration API (candidate migration 0008)

Migration `0008_transaction_bound_membership_role_administration_api.sql` adds a single owner-controlled delegated API for role grants and revocations. The operation is selected as either `grant` or `revoke` and must match the exact signed scope `tenant.membership_roles.grant` or `tenant.membership_roles.revoke`; the acting membership must hold the corresponding active catalogue permission. The actor and target principals are locked in primary-key order, followed by tenant and membership rows, the catalogue singleton, assignment/catalogue source rows, and tenant authority state.

Role assignments become retained episodes with generated assignment IDs. Revocation closes the active episode; a later grant creates a new row rather than overwriting history. Each successful change increments the target membership version and tenant authorization epoch and emits decision, audit, and outbox evidence in the same transaction. The API has no PUBLIC or runtime EXECUTE grant. It does not authorize application protected writes, and it remains a candidate migration pending PostgreSQL 16/17 adversarial acceptance and security review.


## Ordered audit outbox exporter API (candidate migration 0009)

Migration `0009_audit_outbox_exporter_claim_ack_api.sql` adds per-tenant ordered export streams and a separate system-event stream. Existing unexported outbox rows are backfilled in stable `event_id` order; migration fails closed if any legacy row is already marked exported because there is no independently verified cursor to reconcile. Future audit inserts allocate a stream sequence while holding that stream's head row lock in the same transaction as the audit/outbox insert.

The migration adds a versioned event envelope marker, a monotonically increasing lease generation, a random per-batch lease token, lease expiry, and the authenticated exporter identity. The claim API returns only the next contiguous bounded batch for one stream. It refuses to leapfrog an active lease or a missing/exported sequence. Expired leases may be reclaimed with a new token and higher generation. The acknowledgement API requires the exact ordered event IDs, matching generations and token, the authenticated exporter login, and an unexpired lease; it advances the database stream cursor only across a contiguous batch. A crash after archive persistence but before acknowledgement therefore results in safe at-least-once redelivery.

The functions are owned by the dedicated `snarg_audit_exporter_fn_owner` NOLOGIN/NOINHERIT role. That role receives SELECT on the outbox and stream-head tables and column-scoped UPDATE only for lease metadata, attempt count, exported timestamp, and the stream checkpoint. It receives no direct access to the source audit table. Schema CREATE is revoked after function creation. The migration issues no PUBLIC or exporter-login EXECUTE grant and creates no exporter login; the disposable acceptance test grants EXECUTE only inside its isolated database.

The deployment bootstrap must provision `snarg_audit_exporter_fn_owner` as NOLOGIN, NOINHERIT, non-superuser, without database/role creation, replication, or BYPASSRLS attributes, and grant the deployment migrator a non-inheriting SET-only membership. Preflight validates this exact role edge. The eventual `snarg_audit_exporter` LOGIN, its mTLS mapping, and EXECUTE grants remain a separate deployment approval step; no production credential or runtime grant is created by this candidate migration.

The PostgreSQL integration test exercises direct-table denial, bounded ordered claims, a competing exporter being unable to leapfrog a live lease, acknowledgement of an exact batch, lease expiry/reclaim, and stale token/generation rejection. This is database protocol acceptance only: it does not configure an immutable archive, prove archive persistence, create signed external checkpoints, or close F-04. The database cursor is not an independent archive checkpoint, and production deployment remains unauthorized.


## Protected security asset resource (candidate migration 0010)

Migration `0010_protected_security_asset_resource.sql` introduces the first real tenant-scoped application resource in `snarg_app.security_assets`. The application table has no PUBLIC or runtime table grants. Its create/read APIs require the verifier-owned binding for the current PostgreSQL backend and top-level transaction, then call the existing `snarg_control.authorize_current_operation_v1` API using the exact `security.assets.create` or `security.assets.read` scope.

Creation derives tenant and actor identity from the verifier binding; no caller-supplied tenant or actor identifier is accepted. The security-asset insert, authorization decision, `security.asset.created` audit event, and outbox insert share one transaction. Reads are tenant-filtered by the same binding and independently authorized. The migration issues no PUBLIC or runtime EXECUTE grant; a separate deployment grant and the HTTP identity-broker integration remain gated.

The PostgreSQL 16/17 acceptance test is extended to exercise real resource create/read behavior, verify the audit/outbox evidence, and assert a fresh runtime login has no schema, table, or function privileges. This is a database resource/API integration slice; it is not yet the externally exposed runtime HTTP endpoint or complete signed-broker request path.
