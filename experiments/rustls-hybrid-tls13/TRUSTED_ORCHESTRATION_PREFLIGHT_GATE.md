# M9 trusted pre-execution revalidation gate

## What this adds
Migration `0018_trusted_orchestration_preflight_gate.sql` records append-only, tenant-scoped preflight evidence for an approval-bound run. The database independently checks:

- the current PostgreSQL LOGIN owns the run's live, unexpired lease;
- the fencing token is current and the immutable proposal digest matches;
- the approval decision is approved for this exact workflow version and step;
- the workflow version remains active and the step still requires human approval;
- the workflow remains explicitly dry-run with `execution_enabled=false`.

Tenant identity is resolved by the existing trusted `session_user` mapping and RLS. Caller-set GUCs are not identity.

## Critical safety boundary
A successful row is **preflight evidence only**. It is not a bearer token, execution permit, connector authorization, or proof that a downstream side effect is safe. This migration deliberately does not enable execution: M7 workflow definitions remain `execution_enabled=false`. No connector is invoked and no external side effect occurs.

Before any future executor can be enabled, it must perform a fresh, transactionally-bound revalidation immediately before dispatch, verify durable connector-specific authorization and revocation state, enforce idempotency at the destination, and fence stale workers at the side-effect boundary. A database check followed by an unprotected network call is vulnerable to a time-of-check/time-of-use race and is not production-safe.

## Contract tests
The PostgreSQL contract verifies a valid preflight, stale fencing-token rejection, proposal-digest mismatch rejection, tenant isolation despite GUC spoofing, and append-only evidence.
