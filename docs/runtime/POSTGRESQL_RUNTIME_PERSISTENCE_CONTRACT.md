# SNARG-PQ Runtime PostgreSQL Persistence Contract

**Status:** R2 implementation boundary and acceptance contract. This document does not claim that tenant repositories, production database roles, or production migrations are implemented.

## 1. Ownership boundary

The dedicated application runtime is a consumer of PostgreSQL contracts; it is not a schema owner and must never apply DDL at startup.

- The runtime process uses a dedicated, non-owner, non-superuser login with no `CREATEDB`, `CREATEROLE`, or `BYPASSRLS` capability.
- A separate deployment/migration identity applies reviewed, versioned migrations. Migration credentials are never mounted into the runtime container.
- A separate worker identity is required when background workers are introduced. Do not reuse a human identity or the API runtime login as a worker identity.
- Schema/table ownership stays with dedicated non-login owner roles. The runtime must not own schemas, tables, functions, or sequences.
- Runtime privileges are granted explicitly and narrowly. No broad schema-wide write grants, ownership grants, or default PUBLIC execution grants.

## 2. Existing schema is not yet a production interface

The current authority DDL is under `experiments/rustls-hybrid-tls13/migrations/postgresql` and uses the historical schema namespace `aegis_authority`. The directory README labels it experimental.

- Migration 0015 creates the trusted tenant/principal/membership/role/permission authority model, but intentionally issues no runtime or broker grants.
- Migration 0018 creates short-lived OIDC login transaction storage. Its SECURITY DEFINER functions revoke PUBLIC access, but the migration does not grant execution to a production broker role.
- The migration smoke scripts use disposable PostgreSQL databases and test identities. Passing those scripts is not evidence that a production role can or should access the schema.
- Do not duplicate migrations 0015 or 0018 in the runtime crate, silently move their ownership, or rename the schema as part of runtime integration. A future schema migration must explicitly reconcile migration history, ownership, dependencies, and deployment state.
- Do not grant the runtime role direct table access to the OIDC transaction table. The intended interface is the narrow store/consume function pair, after their ownership, grants, and adversarial tests have been reviewed.

Before repositories are enabled, a reviewed migration must define the production role topology and explicit grants for each operation. That migration must be applied by the deployment migration identity, not by the runtime.

## 3. Role and access model

At minimum, deployments must distinguish:

| Identity | Permitted responsibility | Explicitly prohibited |
| --- | --- | --- |
| Schema owner | Own schema objects; run approved migrations | Runtime login; interactive application use |
| Migration identity | Apply versioned DDL and grants during deployment | Serving application requests |
| API runtime | Execute only reviewed broker/session/authority operations | DDL, ownership, direct audit mutation, unrestricted table writes |
| Worker runtime | Execute only worker/outbox operations when introduced | Human login, tenant authority administration |

Role names are deployment-specific. Migrations must not assume a shared database login can represent distinct human approvers or workers. Where a database function relies on `session_user`, the deployment must preserve the intended authenticated database principal rather than hiding all callers behind one shared identity.

The API runtime must not receive broad direct writes to `authority_principals`, `authority_memberships`, `authority_roles`, or `authority_permissions`. Provisioning, suspension, revocation, and role changes require separately reviewed, audited mutation functions or a separately authorized provisioning service.

## 4. Tenant authority access contract

The trusted identity key is the exact `(identity_kind, issuer, subject)` tuple. Email, display name, tenant request parameters, tenant headers, Keycloak groups/roles, and model output are not authority.

For each protected operation:

1. Validate the broker-managed server session.
2. Resolve the principal from the server-side session and exact external identity mapping.
3. In the same database transaction as the protected read/write, verify principal status, tenant status, active and unexpired membership, active role bindings, and exact permission scope.
4. Apply tenant context transaction-locally only after that verification. Never reuse a pooled connection's tenant context across transactions.
5. Fail closed on missing rows, stale versions/epochs, database errors, or ambiguous identity mappings.
6. Do not cache positive membership or permission decisions across requests. Revocation must affect the next protected operation.

The current migration 0015 schema is a foundation, not a complete authorization API. A reviewed access layer must specify transaction isolation, lock/epoch behavior, permission evaluation, and the exact tenant-scoped read/write operations before application repositories are implemented.

## 5. OIDC transaction storage contract

The OIDC broker may store only:
- SHA-256 state hash;
- SHA-256 browser-binding hash;
- an authenticated-encryption envelope containing nonce and PKCE verifier;
- bounded creation/expiry/consumption timestamps.

The AEAD key remains in an external KMS/secret manager. Associated data must bind the envelope to the schema version and OIDC transaction purpose. Plaintext nonce/verifier, authorization codes, tokens, cookies, and client secrets must never be stored in ordinary database columns or logs.

The callback must atomically consume the transaction using the state and browser-binding hashes before decrypting or exchanging the authorization code. A replay, expiry, missing transaction, or browser-binding mismatch must fail without distinguishing those conditions to the browser.

Migration 0018 currently defines `store_oidc_login_transaction` and `consume_oidc_login_transaction`, but grants neither to a production broker role. Before use, review function ownership and EXECUTE grants, add tests for concurrent callbacks and wrong browser binding, and confirm the deployed database role cannot read or mutate the underlying table directly.

## 6. Connection and readiness contract

The runtime's current PostgreSQL connector:
- requires `SNARG_PQ_DATABASE_URL`;
- forces TLS `VerifyFull`;
- uses a bounded pool (1–10 connections);
- uses a five-second acquisition timeout and bounded connection lifetime;
- does not include connection details in returned errors;
- checks readiness with a live `SELECT 1` round trip.

Production deployment must additionally document the trusted CA source and rotation procedure, network allowlists, secret injection/rotation, connection budget across replicas, database failover behavior, and monitoring. A verified TLS mode is necessary but does not itself prove that the intended CA trust bundle is installed or that the endpoint is the intended production database.

Liveness must remain independent of PostgreSQL. Readiness must fail closed when PostgreSQL is unavailable. The runtime must not expose connection strings, credentials, SQL errors, or topology details in health responses.

## 7. Migration and compatibility gates

Before enabling production repositories:

1. Establish one canonical migration owner and version registry. Reconcile the experimental migration directory with deployment automation without copying or replaying migrations against an existing database.
2. Add a migration that creates/validates owner, migration, API runtime, and future worker roles with least privilege. It must be safe to run repeatedly or explicitly fail on conflicting pre-existing roles/ownership.
3. Add narrowly scoped broker/session/authority functions or views with fixed search paths, explicit grants, and reviewed ownership. Revoke PUBLIC privileges.
4. Test grants using the actual non-owner runtime role, not the migration owner or test superuser.
5. Test cross-tenant reads and writes, missing tenant context, forged tenant identifiers, stale authority epochs, revoked memberships, disabled principals, and pooled-connection context reset.
6. Test OIDC transaction single-use consumption under concurrent callbacks, wrong browser binding, expiry, malformed envelope, and key rotation.
7. Test migration from a clean database and upgrade from the supported previous schema. Document forward-fix and rollback boundaries.
8. Add live successful and failed database readiness tests. Keep migration smoke tests separate from runtime integration tests.

## 8. R2 completion criteria

R2 is complete only when all of the following are evidenced:

- [ ] Canonical production migration ownership and upgrade path are approved.
- [ ] Dedicated owner, migration, API runtime, and worker roles are defined and tested with least privilege.
- [ ] Production grants expose only reviewed operations; runtime cannot mutate authority or audit tables directly.
- [ ] Tenant-scoped repository operations enforce current authority transactionally and pass adversarial cross-tenant tests.
- [ ] OIDC transaction storage is accessible only through reviewed functions and passes concurrent single-use tests.
- [ ] TLS trust configuration, secret rotation, pool sizing, failover, and readiness are deployment-tested.
- [ ] CI exercises the non-owner runtime role against disposable PostgreSQL.

Until these gates pass, the runtime's PostgreSQL connectivity foundation is implemented, but production tenant persistence and authorization integration remain pending.
