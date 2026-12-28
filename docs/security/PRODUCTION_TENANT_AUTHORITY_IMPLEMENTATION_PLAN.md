# Production Tenant Authority Integration Plan

**Status:** implementation contract for the production authority workstream; not production DDL, runtime ACL approval, or deployment authorization.

**Branch:** `security/production-tenant-authority-integration`  
**Base:** the current candidate head of PR #317 (`c6a2029`).  
**Scope:** reconcile the canonical `snarg_control` authority model with the protected Tenant Assertion verifier before adding executable authority APIs.

## 1. Non-negotiable boundaries

- **Database boundary decision for the first shared-pool profile:** keep `snarg_control` in the same PostgreSQL database as the identity verifier and protected application transaction, in its own separately owned and restricted schema. The cross-database alternative is not selected because the approved protocol requires challenge verification, authority decision, audit/outbox, and protected work to commit or roll back atomically in one ordinary PostgreSQL top-level transaction. A separate database would require a materially different distributed-transaction and failure model and is out of scope for this profile.
- This schema boundary is logical/privilege isolation, not a claim of network or superuser isolation. Runtime identities receive no direct table access; owners remain NOLOGIN; SECURITY DEFINER entry points are narrow, reviewed, and transaction-bound.

- The canonical production namespace is `snarg_control`; do not promote the experimental `aegis_authority` migration or mechanically copy the test fixture.
- The existing canonical authority fixture is a schema reference only. Its comments explicitly prohibit treating it as a production migration.
- Runtime roles receive no direct table access, no owner-role membership, no DDL, and no ability to set caller-controlled identity context.
- No SECURITY DEFINER API is exposed until it derives identity from a protected binding for the current backend and top-level transaction.
- Keep the native verifier operator-installed and `superuser = true`; do not grant runtime superuser or extension-management capability.
- No production DDL, grants, migration, merge, or deployment is authorized by this plan.

## 2. Production identity-to-authority bridge

The current protected verifier authenticates exact assertion bytes, resolves the trusted key, checks all v1 claims against independent expectations and a DB-issued challenge, and consumes the challenge. It currently returns minimal verified metadata to its caller; it does **not** persist a verifier-owned binding for later authority functions.

The production integration must add a private binding relation under `snarg_identity`, owned by `snarg_identity_owner`. The protected verification function—not the broker runtime—must create the binding only after successful signature, claim, challenge-context, and challenge-consumption checks.

Required binding attributes:

- `backend_pid` and the top-level `xid8` transaction identifier;
- exact tenant, subject, actor class, issuer, audience, operation scope and membership-version claim;
- trusted anchor ID and immutable anchor record version;
- consumed challenge ID, assertion decision ID, nonce digest and verification timestamp.

Do not persist raw nonce, raw assertion bytes, signature bytes, public-key bytes, bearer tokens, or unrelated claims. The binding is transaction-scoped evidence, not a reusable session or credential.

A controlled authority function must accept only the resource/action being requested (and any narrowly justified operation arguments). It must obtain the binding by matching both `pg_backend_pid()` and `pg_current_xact_id()`; caller-supplied tenant, issuer, subject, actor class, role, membership, epoch, or decision identifiers are never identity evidence. Missing, stale, mismatched, or ambiguous binding means deny.

The authority owner receives only the narrow SELECT privilege needed to read binding evidence; it receives no ownership or write privilege over identity objects. The identity verifier remains unable to mutate canonical authority state.

## 3. Canonical authority schema

A separate production migration must implement the reviewed `snarg_control` model with:

- opaque bounded tenant IDs and terminal disabled-tenant state;
- immutable issuer + subject principals with immutable human/service/worker class;
- explicit tenant memberships, validity windows, terminal revocation and retained episode history;
- exact resource/action permission catalogue, roles, role-permission mappings and tenant-scoped membership-role assignments;
- tenant authorization epochs and a serialized global catalogue version;
- append-only authorization decisions and actor-attributed authority audit;
- transactional audit outbox insertion.

The production schema must include evidence fields absent from the current fixture where required: transaction/challenge correlation, stable decision/correlation identifiers, and complete verified actor attribution. Avoid copying fixture columns or triggers without reconciling them against the concurrency contract, the lock plan, and production ownership roles.

## 4. Locking and authorization semantics

All controlled operations follow the canonical lock plan, after the identity binding has been resolved:

1. Principal rows in ascending principal ID.
2. Tenant rows in ascending tenant ID.
3. Membership rows in ascending membership ID.
4. Catalogue singleton when role/permission semantics are read or changed.
5. Catalogue source rows in deterministic primary-key order.
6. Tenant authority-state rows in ascending tenant ID.

A function must not acquire an earlier lock class after a later class. If it discovers more affected rows after advancing the lock order, it must restart from the first class or fail closed.

Authorization must lock and evaluate live principal, tenant, membership, catalogue, and tenant-epoch state in the same READ COMMITTED top-level transaction as the protected operation. It must check exact resource/action permission and actor-class compatibility, default deny unknown/inactive state, and write the decision plus mandatory audit/outbox evidence atomically. No positive authorization cache is permitted in the initial shared-pool profile.

The verifier's anchor/challenge locks precede the authority lock sequence. The full operation must remain on one pinned PostgreSQL backend and one explicit top-level transaction.

## 5. API separation

- **Broker runtime:** may request a narrowly scoped authorization decision; cannot provision members, grant roles, alter catalogue state, or write audit rows directly.
- **Provisioning runtime:** separate trust domain; only narrowly scoped provisioning functions, with actor and tenant derived from the same verified binding and exact delegated permission.
- **Identity verifier owner:** verifies assertions and writes identity bindings; does not mutate tenant authority.
- **Control owner:** owns authority data and controlled authority functions; does not mint identity evidence.
- **Migration role:** deployment-only, NOINHERIT, SET-only membership as already established; no application credentials.

The first production slice should not silently introduce global administrator bootstrap, role delegation, dual-control, or break-glass APIs. Those require separately specified and tested workflows.

## 6. Required PostgreSQL 16/17 acceptance

Use separate sessions and restricted runtime roles that are non-owner, non-superuser, and non-BYPASSRLS. At minimum prove:

1. Only the verifier can create bindings; runtime cannot insert, update, delete, or forge them.
2. A binding works only for its exact backend and top-level transaction; stale binding after commit, rollback, connection reuse, or a new transaction denies.
3. Caller-supplied tenant/subject/actor/epoch/role/GUC changes cannot alter the binding identity.
4. Cross-tenant, unknown principal, actor-class mismatch, inactive tenant, suspended/revoked principal, absent/suspended/revoked/not-yet-valid/expired membership all deny.
5. Unknown/inactive resource/action, inactive role, or missing exact permission denies.
6. Authorization-first versus revocation-first races serialize to the documented outcomes; provisioning versus principal revocation cannot escape the principal lock.
7. Catalogue mutation versus authorization observes one serialized catalogue version.
8. Decision, audit, outbox, epoch and protected operation commit or roll back atomically; injected audit/outbox failure denies and leaves no partial state.
9. Runtime cannot read or mutate authority/identity tables, inherit owner roles, shadow objects through CREATE, or execute internal helpers.
10. Catalog assertions verify object owners, role attributes/membership edges, effective ACLs, function search paths, default privileges and function security-definer flags.

Run the same substantive acceptance on PostgreSQL 16 and 17. Isolated fixture tests are not a substitute for applying the production candidate migration and exercising the actual provider-backed verifier path.

## 7. Sequencing and release gates

1. Validate the latest PR #317 head independently; its prior provider-backed PG16/17 pass was on an earlier SHA.
2. Add and test the production identity-binding persistence boundary.
3. Add the separately reviewed production authority schema migration and catalog-level privilege tests.
4. Add verifier-to-authority controlled authorization and atomic decision/audit/outbox behavior.
5. Add concurrency and revocation adversarial tests on PostgreSQL 16/17.
6. Only after the above, define narrowly scoped deployment grants and a production migration/recovery contract.

This document records the implementation boundary and test contract. It does not claim that any of these production authority components are implemented or accepted.
