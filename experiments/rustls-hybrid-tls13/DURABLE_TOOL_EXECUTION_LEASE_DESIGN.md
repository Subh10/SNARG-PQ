# Durable tool execution: intent, leases, fencing, and reconciliation

**Status:** PostgreSQL reference contract and design gate; not production middleware.
**Scope:** Extends the experimental authority repository. No external provider adapter is authorized by this document.

## Safety invariants

1. **Identity and scope are server-derived.** Tenant, principal type, principal subject, agent, grant, operation, and environment come from verified server context and a persisted authorization decision. Never accept these as authoritative model/request fields.
2. **Persist intent before network I/O.** In one database transaction, revalidate the active agent, invocation binding, exact grant and resource scope; lock relevant authority rows; snapshot grant version; insert immutable semantic intent, request digest, scoped idempotency key, and initial state. No provider call occurs inside the transaction.
3. **Idempotency scope is unique.** Database uniqueness is (tenant, principal type, principal subject, operation, idempotency key). Same key + same digest returns existing execution; same key + different digest is a conflict. Digest is SHA-256 over versioned canonical semantic bytes. Specify canonical JSON and reject duplicate keys/ambiguous numbers; otherwise use schema-specific deterministic encoding.
4. **Leases are claims, not permission.** A worker claims with a short bounded lease and atomically increments a monotonically increasing fencing token. Every renew, transition, and completion is compare-and-swap on execution ID, lease owner, and fencing token. A stale worker cannot overwrite newer durable state.
5. **Recheck before dispatch.** Transition from leased to dispatching re-locks and revalidates agent, binding, grant revocation, grant version, expiry, and current fencing token in one transaction. A revocation committed before this transition prevents dispatch. Record the decision in append-only audit.
6. **Revocation is not time travel.** Revocation after dispatch begins cannot recall a request already accepted by a provider. It cancels pending/leased work where possible, fences workers that have not crossed the dispatch boundary, and marks in-flight/ambiguous outcomes for reconciliation. Never claim instantaneous cancellation of an already-submitted side effect.
7. **Provider idempotency is adapter-specific.** Persist a stable provider idempotency key before first submit. Reuse it only when provider contract guarantees deduplication for the relevant scope and retention window. Record provider capability and lookup semantics. Timeout/lost response is unknown, not failure.
8. **No blind retry after ambiguity.** Reconcile using authoritative provider status. Retry same provider key only when provider guarantees deduplication. If provider status and deduplication are unavailable, stop for operator reconciliation; never automatically resubmit.
9. **Terminal outcomes are immutable.** committed and failed_final are terminal. Corrections are new authorized intents with new idempotency keys; never rewrite history.
10. **Fencing must reach the side-effect boundary.** A database fencing token protects database writes, but cannot alone stop a stale worker calling an external API. Consequential adapters must enforce provider-supported idempotency/fencing or use a separately reviewed execution gateway. Until then, consequential dispatch stays disabled.

## Transaction and worker protocol

- **Create:** lock authority rows in a consistent order (agent, binding, grant); verify authorization and validity using database time; insert intent; commit. Unique-key conflict compares digests and returns existing execution only for exact semantic match.
- **Claim:** select eligible work with FOR UPDATE SKIP LOCKED; increment fencing_token; set owner and bounded expiry; append lease event; commit.
- **Renew:** compare execution ID + owner + token + unexpired lease; extend only within configured maximum lease horizon; append event.
- **Begin dispatch:** lock intent and authority rows in the same global order as revocation; verify lease/token/expiry and exact grant version/revocation/agent state; transition to dispatching; persist stable provider key and audit event; commit. Only then may adapter submit.
- **Revoke:** update grant version and revocation timestamp under row lock; cancel pending/leased intents tied to prior grant version; fence their lease tokens. Do not mark already-dispatching intents safely cancelled; move them to reconciliation/unknown.
- **Complete:** compare-and-swap on execution ID + owner + token. Stale tokens affect zero rows. Persist provider reference/outcome; append immutable audit/lease events in same transaction.
- **Recover:** expired leased work may be reclaimed with a new token because no dispatch was recorded. Expired dispatching work is unknown and must reconcile, not be blindly re-executed.

## Schema added in this milestone

Migration 0002_durable_tool_execution.sql adds:
- tool_execution_intents: tenant-scoped idempotency uniqueness, semantic digest, grant-version snapshot, explicit state, lease owner/expiry, monotonically increasing fencing token, and provider/result references.
- tool_execution_lease_events: append-only acquisition/renewal/expiry/release/fencing history.

The migration is a persistence substrate only. It does not yet implement repository transactions, worker scheduling, lease renewal, provider adapters, crash injection, revocation/dispatch concurrency tests, or downstream fencing. No consequential external side effects are enabled by this milestone.
