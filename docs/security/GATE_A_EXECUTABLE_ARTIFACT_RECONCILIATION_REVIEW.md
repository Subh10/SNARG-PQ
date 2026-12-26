# Gate A Executable-Artifact Reconciliation Review

Status: docs-only review of existing experimental SQL artifacts against the canonical authority migration and proposed Gate A lock order. This is not protocol approval and authorizes no production DDL, runtime grants, deployment, release, or merge.

Reviewed at branch `security/identity-authority-lock-reconciliation`:
- `services/snarg-pq-migrator/migrations/0001_canonical_authority.sql`
- `experiments/rustls-hybrid-tls13/tests/transaction_bound_tenant_identity_poc.sql`
- `experiments/rustls-hybrid-tls13/tests/tenant_authority_transaction_bridge.sql`
- `docs/security/TRANSACTION_BOUND_IDENTITY_VERIFIER_GATE_A_DECISIONS.md`
- `docs/security/CANONICAL_AUTHORITY_LOCK_ACQUISITION_PLAN.md`
- `docs/security/GATE_A_IDENTITY_AUTHORITY_POSTGRESQL_LOCK_GRAPH_TEST_PLAN.md`

## 1. Executive finding

The experimental identity PoC and authority bridge are useful design/test artifacts, but they do not implement the proposed integrated identity-before-authority lock protocol. The bridge contains lock acquisition sequences that conflict with the proposed global order, and it targets a prototype authority schema that is not the current canonical migration. These artifacts must not be treated as executable production specifications or used to justify runtime grants.

## 2. Concrete mismatches

### A. Canonical authority schema versus bridge decision insert

The canonical migration's `snarg_control.authorization_decisions` table contains `correlation_id` and authorization/catalogue versions, but does not define a `transaction_id` column. The experimental bridge inserts `transaction_id` into that table. Therefore the bridge is not directly compatible with the canonical migration as checked in.

Required action before any integration: decide the canonical evidence schema (including transaction/correlation identifiers and immutable verifier evidence), then update migration and tests together in a separately reviewed change. Do not patch production schema solely to satisfy the prototype.

### B. Authorization bridge takes version locks before authority identity rows

In `authorize_current_operation`, the bridge:
1. reads the verifier binding;
2. resolves principal and membership without row locks;
3. locks `tenant_authority_state` and `catalogue_state` `FOR SHARE`;
4. calls the prototype `authorize_operation(...)` predicate afterward.

The proposed authority order requires principal, tenant, membership, catalogue singleton, catalogue source, then tenant authority-state locks. The bridge therefore obtains late-order version locks before it has established the required earlier authority locks. The earlier unlocked principal/membership reads also do not prove that the selected rows remain stable through the decision.

Required action: replace this prototype sequence with one reviewed controlled function that derives the complete identity and authority lock set, acquires it in the approved global order, and only then evaluates and writes. If required rows cannot be determined safely, abort/retry from the beginning or fail closed.

### C. Membership provisioning reverses the proposed principal/tenant order

In `provision_tenant_membership`, the bridge locks the tenant `FOR SHARE` before locking the target principal `FOR UPDATE`. The canonical authority lock plan orders principal rows before tenant rows. The bridge also takes authority-state/catalogue locks before it checks for an existing live membership and performs the insert, while the canonical plan requires the affected membership set and state-row set to be established and locked before the first write.

Required action: redesign provisioning under the integrated protocol. In particular, serialize target-principal membership creation against principal revocation by locking the target principal first, determine the affected membership/tenant set under that lock, then acquire the remaining locks in deterministic global order.

### D. Identity PoC does not serialize emergency key revocation

The PoC's `verify_assertion()` uses an ordinary trust-key SELECT rather than retaining a conflicting trust-anchor row lock through the protected top-level transaction. Its challenge and binding tables are experimental and do not connect to the canonical authority migration. The PoC comments also explicitly exclude production broker authentication, production key custody/rotation, and comprehensive deployment coverage.

Required action: implement and test the trust-anchor serialization point described in Gate A. An unlocked active/status read or incidental FK KEY SHARE lock is not sufficient.

### E. Prototype and canonical schema are distinct systems

The bridge depends on `snarg_identity` objects, prototype `authorize_operation` behavior, and additional prototype roles/grants. The canonical migration intentionally exposes no runtime authorization/provisioning API and revokes PUBLIC access. The bridge's grants and function ownership are not evidence that the canonical migration has a complete protected API.

Required action: keep the bridge isolated as a prototype. Do not apply its grants or SECURITY DEFINER functions to the canonical schema until the identity binding, complete lock graph, function ownership/search_path, row-lock privileges, audit atomicity, and least-privilege behavior are independently reviewed and tested.

## 3. Required follow-up test cases

Add barrier-driven PostgreSQL 16 and 17 tests for:

1. Verifier versus emergency key revocation, both lock-winner orderings; prove the verifier's conflicting trust-anchor lock is retained through top-level transaction end.
2. Challenge double-consumption and rollback after verification; exactly one consumer wins and all effects roll back atomically.
3. Authorization versus principal revocation; prove principal, tenant, membership, catalogue, and tenant-state locks are acquired in the documented order.
4. Provisioning versus principal revocation; cover both lock-winner orderings and multi-tenant principal fan-out.
5. Provisioning versus concurrent membership creation; prove the partial unique index is a final integrity guard, not the primary serialization protocol.
6. Catalogue mutation versus role grant/authorization; prove the singleton/source/state lock sequence and trigger behavior.
7. Audit/outbox failure; prove originating membership/authority mutation and epoch increments roll back.
8. Actual canonical migration compatibility: all SQL statements reference columns, constraints, roles, and functions present in the selected schema revision.
9. Cancellation, lock timeout, backend termination, and pool reuse; prove no stale binding or partial committed effects.

For each scenario, record the exact schema revision, PostgreSQL version, role, session schedule, SQL, expected and observed lock modes, wait evidence, winner/loser result, and committed rows.

## 4. Gate decision

Gate A remains OPEN. The current executable prototypes are not accepted as proof of the proposed integrated protocol. The next implementation step is a disposable-database, least-privilege, barrier-driven test harness built against the canonical migration and a separately approved identity schema. Until those tests pass and the schema/API review is complete, keep the work docs/tests only. No production DDL, runtime grants, deployment, or merge is authorized.
