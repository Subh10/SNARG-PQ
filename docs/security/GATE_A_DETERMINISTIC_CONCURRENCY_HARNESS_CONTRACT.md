# Gate A Deterministic Concurrency Harness — Implementation Contract

Status: harness implementation contract. This document deliberately does not claim that the required race tests exist or pass. It defines the minimum runnable harness before any identity/authority API integration is considered.

## 1. Why the current CI evidence is still insufficient

The separate Gate A PostgreSQL lock-primitives workflow now runs on PostgreSQL 16 and 17. It applies the canonical `services/snarg-pq-migrator/migrations/0001_canonical_authority.sql`, validates the migration/schema and catalog lock graph, and runs the canonical-migration-backed `scenarios/principal_revocation.py` fixture. The existing `lock_primitives.py` target also exercises useful isolation and revocation primitives, but those tests use isolated fixtures rather than reviewed production identity APIs.

The new principal-revocation scenario proves the canonical migration's principal trigger fan-out and the tested fixture lock schedule. It does not prove protected-authorization semantics, production identity integration, or the complete lock graph. The experimental identity PoC and prototype authority bridge remain separate prototype evidence; their schema/functions are not the canonical authority API, and an ordinary trust-key lookup is not proof of a retained revocation lock.

Do not reinterpret green fixture or prototype jobs as Gate A acceptance.

## 2. Harness location and isolation

Create a separate test target under:

```
experiments/rustls-hybrid-tls13/tests/gate_a_lock_graph/
  README.md
  harness.py
  fixtures.sql
  scenarios/
    trust_anchor_revocation.py
    challenge_single_use.py
    principal_revocation.py
    membership_provisioning.py
    catalogue_mutation.py
    audit_outbox_rollback.py
    backend_lifecycle.py
```

The harness must run only against a disposable local CI PostgreSQL instance. It must:
- refuse a non-loopback database host unless an explicit CI-only override is set;
- create a unique disposable database/schema per run and clean it up even after failure;
- record `server_version_num`, migration checksum, role identity, and exact branch commit;
- use separate physical connections for every concurrent actor;
- use explicit `BEGIN` transactions and bounded `lock_timeout` / `statement_timeout`;
- coordinate with Python threading events or PostgreSQL advisory barriers, never timing-only sleeps;
- capture `pg_locks`, `pg_stat_activity`, `wait_event_type`, `wait_event`, backend PID, top-level xid, and SQLSTATE on every blocked/failed step;
- fail if an expected blocker is not observed, even if the final row state happens to look correct;
- emit structured JSON results for each schedule, with the full SQL schedule and winner/loser outcome.

Use the same test source against PostgreSQL 16 and 17. Do not use PgBouncer in this lock-graph suite; backend lifecycle/pool reuse is a separate scenario and must prove the actual pooler mode explicitly.

## 3. Test fixture boundary

The fixture must apply the canonical authority migration from the exact tested commit, then create only disposable identity fixture tables/functions needed for a specific scenario. It must not silently import the old prototype authority schema or prototype bridge.

Until a reviewed production identity migration and controlled functions exist, identity fixture code must be clearly named `fixture_*` and must not be granted to runtime roles. A passing fixture test proves PostgreSQL behavior for that fixture, not production API correctness.

## 4. Deterministic schedules

Every schedule has two explicit orderings where applicable: actor A obtains the contested lock first, and actor B obtains it first. A test must prove the blocked statement is waiting on the expected relation/tuple lock before the first actor is released.

### A. Trust-anchor revocation

- Session V begins the verifier transaction, obtains the proposed conflicting trust-anchor lock, signals LOCK_HELD, and pauses.
- Session R begins revocation and attempts the status update.
- Assert R is blocked by V with the expected tuple-lock conflict.
- Release V; commit V; assert R then commits.
- Reverse the order: R commits first, then V must observe revoked state and reject.
- Assert the verifier lock is held until top-level transaction completion, not merely until a helper statement returns.

### B. Challenge single use

- Two independent sessions attempt to consume one challenge.
- Barrier both at the consume boundary.
- Exactly one may commit the consumed transition and binding; the other must return a defined replay/already-consumed result.
- Repeat with winner rollback; the second session must be able to consume only if the contract explicitly defines rollback as restoring availability.
- Assert there is never more than one committed binding for the challenge.

### C. Principal revocation versus protected authorization

- Authorization session acquires the approved identity and authority lock set and pauses before decision commit.
- Revocation session attempts principal status change and tenant fan-out.
- Assert the expected wait graph and winner semantics.
- Reverse the winner and prove a post-revocation authorization cannot use a stale principal or membership snapshot.
- Include principals with memberships in multiple tenants; assert deterministic ascending tenant/membership acquisition.

### D. Membership provisioning versus principal revocation

- Provisioner locks target principal first, enumerates affected rows, then acquires the remaining approved lock set.
- Revoker races principal status update and membership fan-out.
- Test both winner orderings.
- Also race two provisioners for the same tenant/principal; assert one live membership episode and a defined loser outcome.
- The partial unique index is a final integrity backstop, not a replacement for serialization.

### E. Catalogue mutation

- Authorization/grant operation and role/permission mutation race on the catalogue singleton and source rows.
- Assert singleton/source/tenant-state order and prove trigger updates do not acquire an earlier lock after a later one.
- Include role-permission insert, update, and delete paths.

### F. Audit/outbox atomicity

- Force an outbox insert/constraint failure after the authority audit insert trigger fires.
- Assert the initiating authority mutation, audit row, outbox row, and epoch/version increment all roll back.
- Verify successful mutation commits all expected evidence in one transaction.

### G. Backend lifecycle and cancellation

- Cancel a blocked verifier/provisioner, terminate a backend, and force a lock timeout.
- Assert no partial binding, membership, audit, or outbox effects commit.
- Reuse the logical client connection and prove transaction-local identity cannot leak to the next transaction.
- Keep PgBouncer transaction-pooling tests separate; include a backend PID assertion at every protocol phase.

## 5. CI integration

Add a new workflow (do not overload the existing pgsodium smoke workflow) with a PostgreSQL service/container matrix for `16` and `17`. Run the same harness version against each. Trigger it on changes to:
- canonical authority migration and its tests;
- identity migrations and verifier/authority controlled functions once they exist;
- the harness and its fixtures;
- Gate A security design documents.

Use a least-privilege test role for API-level cases. Use an administrator only for database creation, migration bootstrap, lock diagnostics, and cleanup. CI must not connect to a production database or deploy anything.

## 6. Acceptance criteria

A scenario is accepted only when:
1. both lock-winner orderings are executed where meaningful;
2. the expected wait/blocker is observed in PostgreSQL diagnostics;
3. final committed state and rollback state are asserted;
4. the test is repeated enough to catch nondeterministic schedules without relying on sleeps;
5. the same test passes on PostgreSQL 16 and 17;
6. the exact schema checksum and code commit are attached to the result;
7. no prototype-only function or grant is mistaken for a canonical production API.

## 7. Current gate

The canonical authority migration contains trigger-maintained tenant epochs and catalogue versions, but no production identity schema or controlled authorization/provisioning API. Therefore the full application-level scenarios cannot honestly pass yet. The immediate executable work is to build the disposable harness infrastructure and PostgreSQL lock diagnostics against the canonical migration; application-level race tests remain blocked until the integrated API and identity schema are reviewed.

Gate A remains OPEN. No production DDL, runtime grants, deployment, release, or merge is authorized by this document.
