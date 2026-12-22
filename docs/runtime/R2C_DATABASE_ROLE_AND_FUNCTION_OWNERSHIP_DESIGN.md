# R2c — PostgreSQL Role and OIDC Function Ownership Design

**Status:** Design decision for implementation; not an executable migration and not a production approval.

## Scope

This design closes the ownership and least-privilege gaps discovered while reviewing PRs #179, #248, and #249. It deliberately does not create database roles, alter existing migrations, or grant production access. Those actions must wait until the canonical migration/deployment owner and environment-specific login identities are established.

## Verified current state

1. Migration 0015 creates snarg_authority_owner as NOLOGIN NOSUPERUSER NOBYPASSRLS, transfers the migration-0015 authority tables and their trigger functions to it, and revokes its schema CREATE privilege after object ownership is established.
2. Migration 0018 creates aegis_authority.oidc_login_transactions and two SECURITY DEFINER functions: store_oidc_login_transaction(bytea, bytea, bytea, integer) and consume_oidc_login_transaction(bytea, bytea).
3. Migration 0018 revokes the table and both function privileges from PUBLIC, but does not explicitly transfer ownership of the new table or functions to snarg_authority_owner.
4. The migration smoke script creates aegis_tenant_test, grants it direct access to many experimental authority tables, and grants it execution on the OIDC functions. This is a test harness identity, not evidence of the intended production API/broker privilege boundary.
5. The application runtime currently has a single PostgreSQL pool and health/readiness endpoints. It has no broker-specific pool or tenant repository yet.

## Decision 1 — separate object ownership from application capability

Keep snarg_authority_owner as the non-login owner of authority and OIDC transaction objects. It must remain NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, and NOBYPASSRLS. It is not a runtime identity.

Use separate non-login capability roles:

| Capability role | Allowed responsibility | Must not receive |
| --- | --- | --- |
| snarg_oidc_broker | Execute the two narrowly scoped OIDC transaction functions | Direct table privileges, DDL, ownership, authority-table mutation |
| snarg_api_runtime | Execute only the reviewed tenant/session lookup and protected-operation interfaces once those exist | OIDC transaction functions unless the broker is deliberately co-located and separately reviewed; direct authority-table writes |
| snarg_worker_runtime | Execute explicitly reviewed worker/outbox functions when implemented | Human identity administration or OIDC transaction access by default |

These are capability groups, not login credentials. Deployment-specific LOGIN roles should be created and managed by deployment automation, then granted membership in exactly the required capability group. Do not bake customer/environment-specific login names into a shared migration. Do not grant the API role membership in the broker or worker groups merely for convenience.

The OIDC broker should use a separate database credential/pool from the general API runtime. If the broker is temporarily hosted in the same process, the code must still select the broker pool only inside the OIDC transaction adapter; a general request handler must not be able to borrow it.

## Decision 2 — correct migration-0018 ownership before granting execution

A forward-only ownership/grant migration, applied by the canonical migration identity, should:

1. Verify that snarg_authority_owner exists with the expected non-login, non-superuser, non-BYPASSRLS attributes; fail closed if it does not.
2. Temporarily grant CREATE on aegis_authority to snarg_authority_owner only if required for ownership transfer.
3. Transfer ownership of oidc_login_transactions, store_oidc_login_transaction, and consume_oidc_login_transaction to snarg_authority_owner. The table's index ownership follows its table.
4. Revoke the temporary schema CREATE privilege from snarg_authority_owner; preserve only the schema privileges it needs to use its owned objects.
5. Set both SECURITY DEFINER functions' search path to pg_catalog only. Their references to the table are already schema-qualified; keeping untrusted schemas out of the search path reduces object-shadowing risk.
6. Revoke all table privileges and function EXECUTE from PUBLIC, and explicitly revoke table privileges from each capability role.
7. Grant schema USAGE and EXECUTE on only the two exact function signatures to snarg_oidc_broker.
8. Do not grant direct SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, or TRIGGER on the transaction table to the broker, API, or worker roles.

The migration must not silently change the owner of the schema itself, must not grant membership in snarg_authority_owner to application logins, and must not grant the owner role to the migration identity as a persistent runtime capability. The migration runner must have only the temporary administrative authority required to apply the approved ownership transfer.

## Decision 3 — harden the function contract

The OIDC store/consume functions remain the only database interface for login transactions.

- Store accepts only 32-byte state and browser-binding digests, a bounded non-empty encrypted envelope, and a TTL between 60 and 600 seconds.
- The envelope is application AEAD ciphertext. Its key stays in an external KMS/secret manager; associated data binds the envelope to schema version and OIDC transaction purpose.
- Consume atomically marks the matching, unexpired, unconsumed row consumed and returns the envelope to one callback only.
- The application must consume before decrypting or exchanging the authorization code.
- State and browser-binding mismatch, expiry, missing state, and replay must produce one indistinguishable external authentication failure.
- No plaintext state, nonce, PKCE verifier, authorization code, ID/access/refresh token, cookie, or client secret is persisted or logged.
- The function owner must be the non-login owner role, not a login role. No application role may SET ROLE snarg_authority_owner.

The existing concurrent callback test is useful but must be extended to prove that the actual broker capability role succeeds while direct table access, direct DML, function replacement, and schema DDL fail.

## Decision 4 — tenant repository authorization is a separate interface

Do not give snarg_api_runtime broad access to migration-0015 tables. The future repository interface must expose operation-specific SECURITY DEFINER functions or carefully constrained views, with fixed search paths, explicit ownership, and exact grants.

Each protected operation must bind all of the following in one PostgreSQL transaction:

- Principal identity from the validated server-side session, resolved by exact (identity_kind, issuer, subject).
- Tenant identity selected from trusted server-side membership, never from a request header, query parameter, model output, or unverified token claim.
- Active tenant, active principal, active and unexpired membership, active role assignment, and exact permission scope.
- A current authority epoch/version check that makes membership, role, permission, principal, and tenant revocation visible to the next protected operation.
- Tenant context set transaction-locally only after authority has been verified; pooled connections must not retain context across transactions.

The first repository API should be read-only identity resolution and permission evaluation. Provisioning, role mutation, suspension, and revocation must remain a separately authorized and audited control-plane interface. Do not combine those writes with the general application runtime merely to accelerate the first milestone.

## Required adversarial verification

Run these tests using the actual non-owner capability roles against disposable PostgreSQL:

1. Role attributes: owner is NOLOGIN/NOSUPERUSER/NOBYPASSRLS; broker/API/worker capability roles are NOLOGIN and non-privileged.
2. Broker can execute the two exact OIDC functions and cannot read or mutate the underlying table.
3. API runtime cannot execute broker functions or read/write the OIDC transaction table.
4. Neither runtime role can create objects, alter functions, change ownership, assume the owner role, or bypass RLS.
5. Wrong browser binding, expired state, replay, and concurrent callbacks fail closed; exactly one concurrent consume succeeds.
6. A transaction that changes tenant context rolls back cleanly; a subsequent pooled-connection borrower cannot inherit the prior tenant context.
7. Cross-tenant identity and permission lookups return no data and cannot be coerced by caller-supplied tenant identifiers.
8. Revocation/disablement committed before a protected operation is observed by that operation; race tests define and verify the linearization point.
9. Missing database privileges fail closed without leaking SQL, credential, or topology details to the caller.

CI must run the suite as a non-owner login. Running the tests as the migration user, table owner, or superuser is insufficient.

## Migration and rollout constraints

- First identify the canonical migration registry and the supported upgrade baseline. Migration 0018 currently lives in an experimental migration directory; do not treat that location as production migration ownership.
- Use a forward migration; do not edit an already-applied migration in place.
- Validate both a clean install and an upgrade from the supported prior schema.
- Verify ownership and grants using PostgreSQL catalog queries (pg_roles, pg_class, pg_proc, information_schema.role_table_grants, and has_function_privilege / has_table_privilege).
- Do not add production role memberships until deployment-specific login identities and secret rotation procedures are documented.
- Keep the runtime's general readiness query independent of authority-table privileges; readiness should not become coupled to an unfinished identity subsystem.

## Exit criteria

R2c is complete only when a canonical forward migration, explicit role topology, exact grants, ownership checks, and non-owner adversarial CI tests are implemented and pass. This design document alone does not satisfy those criteria and does not make the current experimental authority schema production-ready.


## Implementation reconciliation — canonical schema and migration ownership

The repository's canonical logical authority decision is recorded in
`docs/security/AUTHORITY_SCHEMA_RECONCILIATION_DECISION.md` and
`docs/security/SNARG_CONTROL_AUTHORITY_SCHEMA_AND_PRIVILEGE_DESIGN.md`.
It selects `snarg_control` as the only canonical authority namespace.
The `aegis_authority` schema and migrations 0015/0018/0019 remain
experimental artifacts; they are not production schema, not an alternate
authority source, and must not be promoted or mechanically renamed.

The R2c implementation in this PR therefore has a deliberately limited status:

- Migration 0019 and its smoke tests demonstrate a forward-only ownership and
  exact-function-grant pattern for the isolated OIDC transaction experiment.
- Migration 0019 does **not** establish canonical production migration
  ownership, production deployment roles, or production broker access.
- The runtime's existing PostgreSQL smoke script is a manually ordered,
  disposable-database CI harness. The directory README explicitly says it is
  not a canonical production migration registry. No production migration
  runner, immutable schema-version ledger, supported upgrade baseline, or
  deployment migration identity has yet been established in this runtime PR.
- The test-only `snarg_control` prototype is the starting point for the
  canonical logical model, but its DDL is not yet approved for production.

Before any tenant repository is implemented, a separate design/review step
must define the production migration owner and migrator, version-ledger and
locking semantics, clean-install and upgrade baselines, ownership/grant
reconciliation against the prototype, and deployment-specific login/secret
provisioning. It must then produce a reviewed canonical forward migration
under the approved production migration location. Do not copy migration 0015,
rename `aegis_authority`, or add tenant repository SQL against that schema.

The first canonical repository should be read-only and operate only through
the approved `snarg_control` authorization interface. It must resolve the
exact validated `(issuer, subject)` and immutable actor class, check current
tenant/principal/membership/role/permission state and authorization versions
within the protected transaction, persist/correlate the decision and audit
evidence as designed, and fail closed on revocation or ambiguity. It must not
accept tenant identity from request headers, query parameters, unverified
claims, or model output.

**Current decision:** keep R2c's OIDC function ownership work as a passing
experimental security pattern; do not claim canonical R2c completion. The next
gate is canonical migration/deployment ownership and production DDL review for
`snarg_control`, followed by non-owner adversarial tests. No production
migration, live database, or `main` branch is changed by this design note.
