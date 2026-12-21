# Concurrent role-grant lifecycle test plan

## Scope

Add real two-session PostgreSQL integration coverage for the atomic role-grant APIs in the isolated tenant-authority prototype. The existing SQL contract proves sequential duplicate rejection and rollback atomicity; it does not prove concurrent behavior.

## Harness requirements

- Use two independent psycopg2 connections authenticated as the broker runtime.
- Establish a distinct transaction-bound verified identity on each connection. Do not copy a binding row or reuse a challenge across sessions.
- Use a thread barrier immediately before the API call so both workers contend on the same immutable target.
- Give each worker a distinct correlation ID and capture SQLSTATE plus returned identifier.
- Commit only a successful API call; roll back every rejected call.
- Apply bounded PostgreSQL lock and statement timeouts. A timeout is a test failure, not an acceptable race outcome.
- After both workers finish, query durable rows and audit records through the administrative test connection.

## Competing activation

1. Provision one eligible request with two distinct live approvals and exact live delegations.
2. Ensure both sessions are independently authorized to activate grants in the same tenant.
3. Release both sessions from a barrier and call `activate_role_grant` for the same request ID and digest.
4. Require exactly one successful activation and one expected duplicate/unique-constraint rejection. Unexpected privilege errors, timeouts, or generic failures fail the test.
5. Assert exactly one grant episode exists for the request, exactly one activation audit event exists for the winning correlation ID, no event exists for the losing correlation ID, and the tenant authorization epoch advanced exactly once.

## Competing revocation

1. Provision and activate one eligible grant episode.
2. Establish two independent, authorized verified human sessions.
3. Release both sessions from a barrier and call `revoke_role_grant` for the same episode, with distinct correlation IDs.
4. Require exactly one successful revocation and one expected duplicate/unique-constraint rejection. Unexpected errors or timeouts fail the test.
5. Assert exactly one revocation row and one revocation audit event exist, only the winner's correlation ID is present, and the tenant authorization epoch advanced exactly once for the revocation.

## Isolation and repeatability

- Use unique tenant/request fixtures per test run so retries cannot reuse immutable IDs or conflict with old audit rows.
- Repeat the race a bounded number of times with fresh fixtures; do not use sleeps as synchronization.
- Keep the tests in the disposable PostgreSQL 16/pgsodium CI environment.
- Do not weaken row locks, uniqueness constraints, authorization checks, or append-only history to make the tests pass.

## Acceptance gate

The concurrency milestone is complete only when both races pass in CI on the PR branch and their durable-state assertions pass. This remains prototype evidence; production integration, independent review, deployment hardening, and operational recovery gates remain separate.
