# R2d — Canonical PostgreSQL Migration and Deployment Model

**Status:** implementation design proposal; not an executable migration, production approval, or authorization to change a live database.  
**Target:** first shared-pool PostgreSQL deployment using the canonical `snarg_control` authority model.  
**Branch:** `runtime/dedicated-application-foundation` (PR #249).

## 1. Decision boundary

The canonical logical authority namespace is `snarg_control`. The SQL prototype at `experiments/rustls-hybrid-tls13/tests/tenant_authority_schema_prototype.sql` is the starting point for logical behavior only. It is a disposable test artifact, not a production baseline.

The `aegis_authority` migrations, including 0015, 0018 and 0019, remain experimental history. They must not be promoted, mechanically renamed, replayed into production, or used as the runtime repository contract.

This proposal separates four concerns:

1. **Schema ownership:** non-login role owns canonical schema objects.
2. **Migration execution:** short-lived deployment identity applies reviewed, immutable migrations.
3. **Application capability:** separate non-login capability roles represent narrowly scoped broker, verifier, provisioning and API operations.
4. **Environment credentials:** deployment automation provisions environment-specific LOGIN identities and secrets; shared SQL migrations do not embed customer-specific login names or passwords.

No application runtime receives migration credentials, owner-role membership, DDL privileges, or direct authority-table mutation privileges.

## 2. Proposed role topology

| Role | Login | Responsibility | Prohibited capability |
|---|---|---|---|
| `snarg_control_owner` | NOLOGIN | Owns `snarg_control` schema and authority objects | Application login; runtime membership |
| `snarg_control_migrator` | Deployment-specific LOGIN or short-lived assumed identity | Applies approved migrations and grants | Serving requests; standing owner membership |
| `snarg_broker_runtime` | NOLOGIN capability | Validated identity lookup and narrowly defined broker operations | Provisioning, direct authority mutation, DDL |
| `snarg_identity_verifier_owner` | NOLOGIN | Owns narrowly scoped verifier functions | Runtime login; broad application access |
| `snarg_provisioning_runtime` | NOLOGIN capability | Future audited provisioning operations only | Broker signing or unrestricted table access |
| API/worker LOGIN identities | Deployment-specific LOGIN | Join only the capability groups needed by that process | Owner, migrator, superuser, CREATEDB, CREATEROLE, BYPASSRLS |

All owner and capability roles must be explicitly checked for `LOGIN`, `SUPERUSER`, `CREATEDB`, `CREATEROLE`, `REPLICATION`, `BYPASSRLS`, `INHERIT`, and role-membership options. A role's existence is not proof that its attributes are safe.

### Migration authority

Do not give the migrator permanent membership in `snarg_control_owner`. The deployment mechanism must grant only the minimum temporary ability needed to apply the approved migration, then revoke it in the same controlled deployment procedure. Prefer a short-lived deployment principal with a narrowly scoped role-assumption mechanism. The exact mechanism depends on the managed PostgreSQL provider and must be validated against its role-grant semantics before SQL is authored.

The owner role remains NOLOGIN and is never exposed as an application secret. No runtime identity may SET ROLE to an owner or migrator.

## 3. Migration registry and runner

The production migration path must be distinct from the current manual experimental smoke script.

Requirements for the canonical runner:

- One ordered migration registry with immutable, monotonically ordered versions and descriptive names.
- Store version, exact migration checksum, application timestamp, runner identity, and success state in a dedicated migration ledger.
- Reject an already-applied version whose checksum differs. Never silently edit or replay an applied migration.
- Acquire a database-scoped advisory lock before reading or changing the ledger; serialize concurrent deployment attempts.
- Apply each migration and its ledger success record atomically where PostgreSQL transactional DDL permits.
- Fail closed on a partial or unknown ledger state. Do not mark a failed migration successful.
- Emit structured, secret-free deployment logs; never log connection URLs or credentials.
- Support a read-only plan/status mode and explicit target database identity confirmation.
- Do not run migrations from application startup, health checks, request handlers, or worker boot.
- Require a backup/restore point and documented forward-fix procedure for migrations that cannot be safely rolled back.

The runner must distinguish an empty database from an existing database with experimental objects. It must not infer that an existing schema is safe merely because a similarly named table exists.

### Framework decision remains open

The runtime currently depends on SQLx 0.8.6 with PostgreSQL support but does not enable SQLx migrations or include a migration binary. Evaluate SQLx's migration support against the requirements above before selecting it. The decision must document ledger/checksum semantics, advisory-lock behavior, transactional DDL handling, embedded versus external SQL, and deployment credential separation. Do not add migration execution to the runtime crate as a shortcut.

## 4. Canonical schema lifecycle

The first canonical migration set must be authored as a new, reviewed `snarg_control` baseline. It must not be a textual copy of migration 0015 or a rename of `aegis_authority`.

Before writing executable DDL, reconcile the prototype against the canonical design and close at least these gaps:

- Explicitly enforce principal identity and actor-class immutability, including all identity-key columns.
- Ensure tenant, principal, membership and role-assignment lifecycle transitions match the selected terminal-revocation rules.
- Ensure every access-affecting mutation increments the correct tenant authorization epoch or global catalogue version transactionally. Review trigger coverage and UPDATE/DELETE behavior, including both sides of relationship moves.
- Enforce tenant-aware composite foreign keys for membership-role and related assignments.
- Persist allow/deny decision evidence and bind it to validated actor class, exact operation, tenant, versions and correlation identifiers.
- Make authority mutations and their actor-attributed audit events atomic; audit failure must roll back the mutation.
- Keep audit append-only for ordinary roles and define independent export/checkpoint custody. Database-local triggers do not protect against owner/superuser rewriting.
- Replace fixture-level `granted_by` text with a verified actor binding in a reviewed provisioning API.
- Define bootstrap, break-glass and dual-control boundaries before any privileged operator path is enabled.
- Review every SECURITY DEFINER function owner, fixed search_path, PUBLIC privilege, default privilege, schema grant and role membership.
- Verify all required extensions and provider capabilities without granting the runtime extension-install privileges.

The existing prototype's `CREATE ROLE IF NOT EXISTS`-style conditional checks are not sufficient for production: if a role already exists with unsafe attributes, a migration must detect the mismatch and stop rather than accept it. Likewise, schema/object pre-existence must be explicitly classified; never silently adopt objects with unknown ownership or provenance.

## 5. Clean install and upgrade strategy

Two independent deployment paths are mandatory:

### Clean install

1. Provision the database and environment-specific migration LOGIN identity through infrastructure/deployment automation.
2. Apply the canonical migration baseline to an empty database.
3. Assert schema and object ownership, role attributes, memberships, ACLs, default privileges, function owners and function search paths from PostgreSQL catalogs.
4. Provision only the intended runtime LOGIN identities and grant exact capability memberships.
5. Run the application integration suite as those real LOGIN identities, not as a superuser, schema owner, or `SET ROLE` simulation.
6. Confirm the runtime cannot create/alter/drop objects, read protected authority tables directly, mutate audit rows, or assume owner/migrator roles.

### Upgrade

The supported predecessor must be named and reproducible. Before upgrade testing, inspect whether the target contains only the expected legacy application schemas or also experimental `aegis_authority` artifacts.

- Never treat `aegis_authority` as canonical data to rename in place.
- Never replay migrations 0015–0019 as the production authority baseline.
- If any experimental authority data must be retained, define a separately reviewed export, mapping, validation, and import procedure; do not silently migrate or merge identities.
- Test upgrade from each explicitly supported predecessor snapshot, including ledger mismatch and interrupted deployment scenarios.
- Verify application compatibility before and after each migration boundary.
- Document rollback limits and forward-fix steps; do not promise rollback for irreversible data transformations.

Until a supported predecessor and data-preservation policy are specified, only clean-install testing can be considered in scope. Production upgrade support remains unapproved.

## 6. Deployment credential and secret lifecycle

- Migration credentials are injected only into the isolated deployment job and are absent from runtime containers, worker containers, images, build artifacts and application environment.
- API, broker, verifier and worker credentials are distinct where their capabilities differ. Do not reuse one pool credential across trust boundaries.
- Passwords or certificates are generated and stored by the deployment secret manager; no secret literals are committed to SQL, source, CI logs or fixtures intended for production.
- Define rotation with overlap, connection-pool recycling, revocation of old credentials, emergency rotation and audit evidence.
- Restrict network access by workload identity and environment; use TLS certificate and hostname verification with a managed CA bundle and documented rotation.
- Bound total connections across replicas and processes, not merely per-process pool limits.
- Deployment must verify the database endpoint/environment before applying DDL; production and test credentials must not be interchangeable.

## 7. Required verification matrix

| Area | Required evidence |
|---|---|
| Role safety | Catalog assertions for attributes, memberships, grant options and owner separation |
| Ledger integrity | Same-version checksum mismatch rejected; gaps/unknown state rejected |
| Concurrency | Two simultaneous migration jobs serialize; second observes completed ledger |
| Failure atomicity | Injected migration failure leaves no false success record; recovery behavior documented |
| Clean install | Empty PostgreSQL database reaches exact expected schema/ACL state |
| Upgrade | Every supported predecessor upgrades with preserved required data |
| Runtime isolation | Actual API/broker/worker LOGIN roles fail DDL, owner assumption, direct table mutation and forbidden function calls |
| Tenant isolation | Cross-tenant, forged selector, revoked membership, stale epoch and pool-reuse tests deny |
| Audit integrity | Mutation and truncate denied to runtime roles; audit failure rolls back authority mutation; export lag detectable |
| Operations | TLS trust, secret rotation, failover, connection budget, backup/restore and deployment logs tested |

The PostgreSQL CI service should run clean-install and supported-upgrade suites with disposable databases and actual restricted LOGIN identities. Experimental migration smoke tests remain separate and must be labelled as such.

## 8. Implementation sequence and stop gates

1. Review this design against the canonical authority decision, first-deployment identity profile, schema design and full prototype.
2. Select and document the migration runner only after its locking and checksum behavior is verified.
3. Revise the prototype and adversarial tests until its logical behavior matches the canonical design.
4. Obtain independent PostgreSQL/security review of role topology, ownership transfer, SECURITY DEFINER functions and migration failure semantics.
5. Author the first canonical migration baseline and migration ledger/runner on a dedicated follow-up branch.
6. Test clean install, upgrade from the explicitly supported predecessor, concurrent deploy, failure recovery and real-role ACLs.
7. Only then implement the read-only tenant identity repository against the reviewed authorization interface.
8. Keep full OIDC callback/session implementation and any production deployment as separate approval gates.

## 9. Explicit non-authorization

This document does not create roles, apply DDL, modify a live database, grant production access, approve a migration framework, authorize data conversion, change `main`, merge PRs, or declare R2/production readiness complete.
