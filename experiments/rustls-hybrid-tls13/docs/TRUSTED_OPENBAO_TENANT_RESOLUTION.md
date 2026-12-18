# M17 — Trusted tenant-to-OpenBao key resolution

## Security boundary

M17 resolves the active evidence-encryption key from the authenticated PostgreSQL
LOGIN. It does not accept a tenant ID, key ID, provider, mount, or key name from
an API request or other caller-controlled field.

The resolver starts a transaction, assumes the shared NOLOGIN
`snarg_tenant_runtime` role, sets a bounded statement timeout, and obtains
`session_user` plus `aegis_authority.current_tenant_id()`. The latter maps the
authenticated LOGIN through the protected tenant-role map. Forced RLS then
limits visible key metadata to that tenant.

Exactly one active key must be visible. Missing tenant mapping, multiple active
keys, wrong LOGIN, unsupported provider, invalid UUID/version, or malformed
reference fails closed.

## OpenBao key reference format

Register OpenBao keys with provider `openbao_transit` and a non-secret
reference in this canonical form:

`openbao-transit://<transit-mount>/<key-name>`

Example: `openbao-transit://transit/tenant_a_evidence`.

The reference contains no endpoint, token, password, query, or fragment.
The OpenBao endpoint and short-lived token are supplied independently by the
deployment/workload-identity layer. Never store OpenBao credentials in
PostgreSQL key metadata.

## Limits and follow-up gates

- This is a trusted metadata resolver, not token acquisition or renewal.
- It does not provision keys, rotate keys, or change key lifecycle state.
- The resolver does not instantiate a provider until the deployment supplies
  authenticated OpenBao endpoint/token configuration.
- Live PostgreSQL contract coverage and a live OpenBao round-trip remain
  required before enabling production evidence writes.
- Historical `legacy_plaintext` evidence remains outside this milestone.
