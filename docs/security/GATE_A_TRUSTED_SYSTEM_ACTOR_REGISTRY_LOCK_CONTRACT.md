# Gate A — Trusted System-Actor Registry and Lock Contract

Status: proposed design decision for review, stacked on the identity/authority lock-order reconciliation. Documentation only. No production schema, verifier, function, grant, deployment, release, or merge is authorized. Gate A remains OPEN.

## 1. Current schema gap

The canonical authority migration has no protected system-actor registry. `authority_audit` requires non-empty `actor_issuer` and `actor_subject` and permits `actor_type='system'`, but those columns record attribution; they do not authenticate the caller or prove that a component is entitled to emit a global lifecycle event.

An opaque actor handle, request field, custom GUC, HTTP header, or caller-selected issuer/subject is not authentication. The effective `current_user` inside a SECURITY DEFINER function is also not the original caller identity.

## 2. Recommended registry contract

Introduce a deployment-owned, append-only-or-versioned system-actor registry only in a separately reviewed identity migration. Each record should contain:
- immutable actor ID;
- canonical issuer and subject;
- actor class and narrowly enumerated allowed global event classes;
- authenticated component binding (database login role or trusted workload identity);
- enabled/disabled lifecycle state;
- monotonic record version and lifecycle timestamps.

Application runtime roles must have no direct SELECT/INSERT/UPDATE/DELETE privileges on this registry. Registry changes are controlled administrative lifecycle operations and must themselves be audited through the canonical audit/outbox path. Actor identifiers are non-secret attribution values, not bearer credentials.

## 3. Authentication modes

Accept only one of these trusted-boundary modes, selected explicitly by deployment configuration:

**Mode A — dedicated database login per control-plane component.** Bind `session_user` (the authenticated login role) to one or more explicitly authorized registry records. SECURITY DEFINER code must use the authenticated session identity, not its own `current_user`. A shared login role cannot distinguish components and is not sufficient for this mode.

**Mode B — separately authenticated workload identity.** A trusted gateway/verifier authenticates the workload identity and creates a protected binding scoped to the backend PID and top-level transaction ID. The binding is non-caller-forgeable, one-use or transaction-limited, and cannot be created by ordinary runtime roles. A shared database login alone is not proof of component identity.

Do not silently combine modes or fall back from a failed identity check to caller-provided fields. If neither mode is available, global system-actor events fail closed. Tenant-scoped service and worker actions continue to use canonical tenant principals, never a global system actor.

## 4. Registry lock placement

If actor authorization is checked against mutable registry state inside the PostgreSQL transaction, acquire and retain the relevant registry row lock before any trust-anchor, challenge, binding, or canonical authority lock.

The combined candidate order is therefore:

1. System-actor registry rows, ordered by immutable actor ID (only for operations requiring global system attribution).
2. Trust-anchor rows, ordered by issuer/key ID/audience/record version.
3. Challenge rows, ordered by challenge ID.
4. Verified-binding rows, ordered by binding ID.
5. Principal rows, ascending principal ID.
6. Tenant rows, bytewise tenant ID.
7. Membership rows, ascending membership ID.
8. Catalogue-state singleton.
9. Catalogue source rows, deterministic primary-key order.
10. Tenant authority-state rows, ascending tenant ID.

The registry row lock must conflict with disable/revoke/update operations so that a lifecycle change cannot race past an in-flight protected operation. Registry lifecycle mutation must use the same leading lock class before trust-anchor or authority locks. No path may acquire a registry lock after entering a later class.

This is a candidate order, not a proven PostgreSQL lock graph. Before implementation, inspect registry uniqueness/FKs, audit/outbox triggers, cleanup, administrative tooling, and every other implicit lock edge. If the registry can be authenticated entirely outside the database transaction without a mutable in-transaction authorization check, document that alternative and its revocation semantics rather than pretending the registry lock is unnecessary.

## 5. Audit and lifecycle semantics

For a global system event:
- set `tenant_id` to NULL;
- derive `actor_issuer`, `actor_subject`, and `actor_type='system'` from the protected registry record;
- include the immutable actor ID and registry version in structured evidence;
- use a server-generated correlation ID;
- record the lifecycle event and enqueue its outbox record in the same transaction;
- never include private keys, bearer tokens, workload assertions, or secret material.

A registry disable/revoke operation must serialize against event emission. The policy must state whether an event authorized before the disable commits after it, or whether the disable must wait for all in-flight events. The proposed row-lock protocol chooses serialization by the registry row: whichever transaction acquires the conflicting lock first is ordered first. Test both winner orders and document the externally visible result.

## 6. Required acceptance

On PostgreSQL 16 and 17 with non-superuser least-privilege roles, test:
1. Unknown, disabled, and cross-component actor rejection.
2. Caller-supplied actor ID/issuer/subject/GUC/header spoofing rejection.
3. SECURITY DEFINER execution proves `session_user` is used correctly and `current_user` is not treated as caller proof.
4. Shared-login deployment cannot claim Mode A; Mode B requires a protected backend/xid-bound identity.
5. Registry disable versus global event emission in both lock-winner orders.
6. Registry lock is acquired before trust-anchor/challenge/binding/authority locks and retained through top-level transaction end.
7. Audit/outbox failure rolls back the lifecycle mutation and emitted event atomically.
8. Runtime roles cannot read or mutate registry records or bypass controlled functions.
9. Cancellation, backend termination, rollback, and pooled-connection reuse leave no reusable actor binding.
10. Actual blocker PIDs, lock rows, backend PID, top-level xid8, SQLSTATE, and final committed/rollback state are captured.

Fixture-only tests do not satisfy this contract. Gate A remains OPEN until the actual registry, trusted identity boundary, controlled functions, and acceptance tests exist and pass.

## 7. Decision requested before DDL

Reviewers must explicitly select Mode A or Mode B for each deployment profile, confirm whether the registry row lock is held through transaction end, approve the leading registry lock class, and approve the disable-versus-in-flight-event semantics. Do not create the registry table or grants until those decisions and the complete implicit lock graph are reviewed.
