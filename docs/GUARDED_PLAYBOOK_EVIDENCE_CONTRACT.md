# Guarded playbook evidence contract (M5)

## Scope

Migration `0015_guarded_playbook_foundation.sql` adds a tenant-isolated registry for versioned playbook definitions, immutable run requests, and append-only approval decisions. It is an approval and evidence foundation only. **There is no playbook executor, worker, tool invocation, credential mutation, or autonomous response path.**

## Trust boundaries

- Tenant identity comes only from the protected PostgreSQL `session_user` mapping introduced in migration 0011. Caller-supplied tenant IDs are constrained by forced RLS.
- Playbook versions are immutable after insertion. Runtime lifecycle transitions are one-way: `draft → active → disabled`; disabled versions cannot be reactivated. Publish edits as a new version.
- A run request can reference only an active playbook version in the same tenant.
- The requested action list must exactly equal the active version's `definition.proposed_actions`; a caller cannot substitute a different action list at request time.
- Run requests snapshot a 32-byte evidence digest and are append-only. The application must compute that digest over a documented canonical evidence representation; this migration validates length, not cryptographic provenance.
- Approval is a separate append-only record. Its authenticated database login must differ from the requester's login. The database column is populated from `session_user`, not caller-provided actor text.
- Composite tenant-aware foreign keys bind requests to tenant-owned playbooks and, when supplied, investigation cases.
- RLS is ENABLED and FORCED for all three tables.

## Current limitations

- Approval records do not dispatch or authorize execution. They are evidence of a second-person decision only.
- No runtime API, analyst authorization middleware, policy engine, action executor, queue, lease/fencing protocol, expiry worker, cancellation flow, notification, SIEM/SOAR integration, or external immutable audit sink is implemented.
- The database cannot prove that a human understood an action or that the evidence digest was correctly produced.
- The test contract provisions a second tenant-A LOGIN identity to exercise approval separation; production must provision and govern distinct human/operator database identities through its trusted identity gateway.
- Production deployment still requires operational key/credential management, rate limits, approval expiry/revocation semantics, concurrency tests, external audit retention, and independent security review.

## CI acceptance contract

The PostgreSQL 16 CI contract applies migrations 0001–0015 in order and verifies:
1. tenant A can create a versioned draft, activate it, and submit a matching run request;
2. a run proposal that differs from the active definition is rejected by the migration guard;
3. the requester cannot approve their own request;
4. a second authenticated login mapped to the same tenant can record an approval;
5. tenant B cannot read tenant A's playbooks, requests, or approvals;
6. run requests and approval evidence cannot be updated/deleted by runtime roles.

Passing CI validates this database contract at the tested commit. It does not establish production readiness or safe autonomous response.
