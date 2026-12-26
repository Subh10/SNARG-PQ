# Gate A lock-graph harness bootstrap

This directory is the disposable PostgreSQL harness boundary. The current
bootstrap is deliberately a **preflight and diagnostics tool**, not a passing
concurrency suite and not Gate A acceptance.

## Safety boundary

- Requires `GATE_A_DATABASE_URL` (or `--dsn`) to be a PostgreSQL URL (`postgres://` or `postgresql://`) with an explicit host, pointing to loopback PostgreSQL. Libpq keyword/value DSNs and hostless URLs are rejected.
- Refuses database names that do not start with `snarg_gate_a_`.
- Accepts PostgreSQL 16 or 17 only.
- Does not create/drop databases, apply migrations, alter roles, issue grants,
  or modify production data.
- Records the canonical migration SHA-256, server version, role, commit,
  backend PID, transaction ID (when assigned), `pg_locks`, and
  `pg_stat_activity` snapshot.
- Emits JSON with explicit BLOCKED/NOT_RUN statuses. `acceptance` is always
  false in this bootstrap.

## Local disposable invocation

Install the test-only dependency and create a disposable local database whose
name begins with `snarg_gate_a_`. Use an explicit loopback host (`127.0.0.1`,
`::1`, or `localhost`) in the connection URL:

```sh
python3 -m pip install psycopg2-binary
export GATE_A_DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/snarg_gate_a_local'
python3 experiments/rustls-hybrid-tls13/tests/gate_a_lock_graph/harness.py \\
  --commit "$(git rev-parse HEAD)" --output gate-a-preflight.json
```

Do not point this at a shared, staging, or production database. Do not use
PgBouncer for lock-graph diagnostics. The activity snapshot is limited by the
connecting role's PostgreSQL monitoring privileges; it does not elevate the
role or grant `pg_read_all_stats`.

## Current scenario status

The canonical authority migration is inspected and checksummed, but the
repository does not yet contain the reviewed production identity schema and
controlled authorization/provisioning API required to test the complete
identity/authority races. Scenario files must not simulate those APIs and
claim production acceptance. The current `lock_primitives.py` target exercises PostgreSQL behavior on isolated disposable fixtures: `FOR SHARE` blocks a non-key update, `FOR KEY SHARE` does not, both trust-anchor revocation lock-winner orders, concurrent conditional challenge consumption (exactly one committed binding), challenge-consumption/binding rollback atomicity, preparatory challenge-issuance and verified-binding rollback atomicity, challenge-issuance isolation, and verified-binding isolation. The two Model A isolation checks assert that the fixture identity tables have no triggers or foreign keys crossing into the authority fixture and that preparatory writes acquire no authority-relation locks or mutate authority state. These are fixture-level database primitive tests only; they do not exercise production identity APIs or establish Gate A acceptance. The separate CI workflow runs this target on PostgreSQL 16 and 17.

The current principal-revocation scenario,
`scenarios/principal_revocation.py`, seeds uniquely named fixture rows in the
canonical migration's real `principals`, `tenants`, `memberships`, and
`tenant_authority_state` tables. It executes both winner orders with separate
physical connections, observes the blocked principal-row lock through
`pg_blocking_pids`, and verifies the real `principal_epoch_update` trigger
increments every tenant epoch for a principal with memberships in two tenants.
The test follows the proposed fixture lock order: principal, tenants in C
(bytewise) order, memberships by ID, then tenant authority-state rows in C
order. It uses no production identity function, creates no runtime grants, and
does not establish protected-authorization correctness or Gate A acceptance.
The scenario runs after the canonical migration contract on PostgreSQL 16 and
17.

The current membership-provisioning scenario,
`scenarios/membership_provisioning.py`, exercises five schedules against the
canonical migration: single-tenant provisioning wins before revocation,
single-tenant revocation wins before provisioning, two concurrent
single-tenant provisioners target the same principal/tenant, and both winner
orders for a principal that already has memberships in two tenants while a
third tenant is the provisioning target. The multi-tenant schedules lock the
principal, enumerate all existing membership tenants plus the target, lock
all tenant rows in C (bytewise) order, lock all principal memberships by ID,
and lock all affected tenant-authority-state rows in C order before mutation.
They verify that the trigger fan-out updates every affected tenant epoch,
including the newly provisioned tenant when provisioning wins, and that
revocation winning first prevents creation of the third-tenant membership.
The scenarios observe principal-row blockers with `pg_blocking_pids`, confirm
the partial unique index permits only one live episode, and check the real
membership/principal epoch-trigger effects. They use separate physical
connections and fixture functions only. They do not invoke a production
provisioning function, issue runtime grants, or establish Gate A acceptance.
The scenario runs on PostgreSQL 16 and 17 after the canonical migration test.

The remaining production-interface scenarios still require reviewed identity
migrations and controlled authorization/provisioning APIs. Until those exist,
do not report identity/authority race acceptance.

See
`docs/security/GATE_A_DETERMINISTIC_CONCURRENCY_HARNESS_CONTRACT.md`.
