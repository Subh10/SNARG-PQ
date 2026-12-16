# M10 read-only connector authorization boundary

## Scope
Migration `0019_read_only_connector_authorization.sql` introduces three tenant-scoped records:

- connector grants, issued only by a separate member of the `snarg_connector_authority` role;
- append-only revocations, issued by the same separate operator authority;
- append-only, idempotent dispatch intents for exactly one connector: `local_evidence_reader`.

Grants are bound to a tenant, authenticated worker LOGIN, workflow version, step, connector and a short expiry (at most 24 hours). The permitted scope is read-only and explicitly forbids external side effects. The database accepts an intent only when the worker owns the current unexpired fenced lease, matching M9 preflight evidence exists, the proposal digest matches, the workflow is still active and execution-disabled, the exact approval-gated step matches, and the grant is current and not revoked.

## Hard safety boundary
This PR records an authorization decision and a deduplicated intent. It does **not** run a connector, read local files, contact a provider, perform a network request, or mutate an external system. It is not a general execution engine and does not enable `execution_enabled`.

A future read-only connector worker must revalidate grant expiry/revocation and the current lease immediately before each read, constrain resource paths to an allowlisted root, prevent symlink/path traversal, enforce byte/time limits, redact secrets, and emit content digests rather than raw evidence into orchestration audit. A database transaction cannot make a later filesystem/network action atomic; the worker must treat this as a separate side-effect boundary.

## Identity and tenancy
Tenant isolation continues to derive from authenticated `session_user` via `aegis_authority.current_tenant_id()`; GUCs are not identity. Grant/revocation operators use a separate privileged role, not the runtime worker identity. Each tenant uses dedicated LOGIN credentials and a tenant-scoped pool.

## Contract tests
The PostgreSQL test creates a distinct connector-authority LOGIN, grants a short-lived read-only capability, records an intent, rejects duplicate idempotency keys, revokes the grant, rejects subsequent intents, verifies tenant isolation under GUC spoofing, and verifies append-only evidence.
