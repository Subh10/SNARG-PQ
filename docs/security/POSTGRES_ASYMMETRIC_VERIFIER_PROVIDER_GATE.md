# PostgreSQL Asymmetric Verifier — Provider and PoC Gate

Status: research note; no extension has been selected or installed in the SNARG-PQ test or production environment.

## Candidate API

The pgsodium documentation exposes:

```sql
pgsodium.crypto_sign_verify_detached(
    signature bytea,
    message bytea,
    public_key bytea
) RETURNS boolean
```

The documented detached signature functions use libsodium's public-key signature API. The broker should sign assertions outside PostgreSQL; the database should receive only the public verification key. Never put a broker private key in a SQL table, GUC, assertion, application log, or database connection parameter.

The PoC must verify the exact installed function signature and key/signature sizes from the installed extension catalog and the pinned extension release. Do not infer them from a floating documentation page.

## Initial provider compatibility findings

| Environment | Current evidence | Decision |
|---|---|---|
| Self-managed PostgreSQL 14+ | pgsodium 3.x documentation states PostgreSQL 14+ and describes source/PGXN installation requiring native build dependencies and PostgreSQL development headers. | Candidate for an isolated PoC only; operator owns patching and extension supply chain. |
| Supabase managed PostgreSQL | Supabase labels pgsodium pending deprecation and explicitly does not recommend new usage. | Do not make pgsodium a required production dependency for Supabase. |
| Other managed PostgreSQL providers | Not assessed in this spike. Extension availability, version pinning, function allowlists, upgrade policy, and support commitments vary. | Unsupported until provider-specific evidence is collected. |

Sources:
- https://pgxn.org/dist/pgsodium/
- https://github.com/michelp/pgsodium
- https://supabase.com/docs/guides/database/extensions/pgsodium

## Required PoC setup

Use a disposable PostgreSQL 16 instance with a pinned, audited pgsodium build. Record:
- PostgreSQL server version and image digest;
- pgsodium extension version, package/source commit, build provenance and libsodium version;
- extension schema, owner, function owners and EXECUTE grants;
- whether the provider allows installation/upgrades and who can install native code;
- the exact public-key and signature lengths returned by the installed API.

Install the extension only as a controlled migration/admin principal. Keep the extension in its dedicated schema and fully qualify every call (for example, `pgsodium.crypto_sign_verify_detached`). Use fixed `search_path` on every SECURITY DEFINER function and ensure runtime roles cannot create objects in any searched schema.

The verifier wrapper must:
1. Accept only bounded assertion bytes, signature bytes and a key identifier; never accept a public key supplied by the caller.
2. Resolve the active public key from a protected trust-anchor table owned by a dedicated NOLOGIN role.
3. Verify the signature using the fully qualified extension function.
4. Strictly parse and validate a versioned canonical assertion format, issuer, audience, tenant, immutable subject, actor type, issued-at/not-before/expiry, key ID and challenge binding.
5. Atomically consume a one-time challenge bound to the current database backend and transaction before exposing the verified identity.
6. Return no partial claims on failure and fail closed if the extension, key, parser, clock or challenge store is unavailable.

Revoke unnecessary privileges explicitly. Runtime principals must not own the extension schema, alter trust anchors, install extensions, or access any private signing material. Audit all extension functions and default privileges; do not assume the extension's default grants are appropriate.

## Mandatory adversarial test matrix

Run with actual non-owner, non-superuser, non-BYPASSRLS logins:

- valid signature for tenant A is accepted only for its bound tenant/subject/backend/transaction;
- one-bit mutation of assertion or signature is rejected;
- signature from an unknown, retired, revoked or wrong-issuer key is rejected;
- wrong issuer, audience, actor type, tenant, subject, expiry and not-before are rejected;
- caller-supplied public key cannot override the protected key registry;
- replay in another transaction or backend is rejected;
- two concurrent consumers of one challenge cannot both succeed;
- rollback, cancellation, connection reset, backend PID reuse and pooled connection reuse cannot transfer identity;
- forged legacy `aegis.*` GUC values do not change the verified identity;
- tenant A cannot read or mutate tenant B rows through direct SQL, RLS-protected tables or any SECURITY DEFINER entry point;
- runtime roles cannot replace verifier functions, modify trust anchors, create search-path shadow objects, or execute a signing path;
- key rotation and emergency revocation behave as documented.

A successful signature check alone is not a successful tenant-isolation proof.

## Portability decision

Keep the verifier behind one small database capability boundary, but do not claim portability until each supported provider has a tested implementation. If pgsodium is unavailable or operationally deprecated, evaluate a provider-supported native verifier or a different architecture. An external verifier's unsigned response is not trusted merely because the application says it is valid; the database must receive an authenticated proof that cannot be forged by SQL callers and must bind it to the current transaction.

## Exit criteria

No migration conversion and no closure of issue #177 until:
- a reproducible PostgreSQL 16 PoC passes the entire adversarial matrix;
- target managed providers and extension lifecycle are confirmed;
- a PostgreSQL security specialist reviews the trust boundary;
- CI runs on the exact implementation commit and test environment;
- failure modes, rollback, pooler modes, key rotation and incident response are documented.

This document is a test plan, not implementation or independent assurance.
