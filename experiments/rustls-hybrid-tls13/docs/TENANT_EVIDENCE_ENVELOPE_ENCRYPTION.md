# Tenant Evidence Envelope Encryption — M15

## Scope

M15 begins the tenant-scoped key-management control plane for evidence encryption at rest. PostgreSQL stores external KMS key references and immutable lifecycle events only; it never stores raw key material.

OpenBao Transit is the first implementation target. AWS KMS, Azure Key Vault, Google Cloud KMS, and other providers remain possible future adapters behind the same provider trait. A registered key reference is metadata, not proof that a provider is reachable or correctly configured.

## Security invariants

- Key records are tenant-scoped and protected by forced RLS using `aegis_authority.current_tenant_id()`; caller-controlled GUCs are not identity.
- A dedicated retention/key operator capability is required for key registration and lifecycle events.
- At most one key version per tenant may be marked active.
- Key lifecycle events are append-only and actor-bound to PostgreSQL `session_user`.
- No DEK, KEK, plaintext secret, cloud credential, or provider response is persisted in this schema.
- No automatic key rotation, key deletion, unwrap operation, or KMS network call is implemented by this migration.

## Evidence payload cutover

Migration `0023_encrypted_evidence_payload_storage.sql` changes the M12 evidence table so that:

- Existing M12 rows are explicitly tagged `legacy_plaintext`. They remain immutable and are not silently rewritten or deleted.
- New rows default to `envelope_v1` and must contain ciphertext, a 12-byte nonce, bounded KMS-wrapped DEK, ciphertext SHA-256, and a tenant-scoped key ID/version.
- New plaintext-only inserts are rejected by the database trigger. The trigger also checks the ciphertext digest, ciphertext/tag size relationship, active tenant key version, and the existing live lease, approval, preflight, read-only grant, resource scope, and revocation bindings.
- The Rust `TrustedPostgresEvidenceResults::persist_encrypted` adapter sanitizes upstream evidence, creates tenant/result/run/grant/resource/key-bound AAD, encrypts with AES-256-GCM, asks the injected provider to wrap the DEK, and persists ciphertext only.
- Retrieval returns envelope metadata. `decrypt_record` reconstructs the authenticated context, asks the provider to unwrap the DEK, authenticates/decrypts, and verifies the stored sanitized-plaintext digest.

The cryptographic module uses OS randomness and zeroizing DEK buffers. The automated integration test uses a deliberately insecure test-only provider that returns the DEK bytes; it is not a production KMS implementation.

## Important historical-data boundary

The database may still contain M12 rows tagged `legacy_plaintext`. The new-write cutover does not make those historical rows encrypted. A separately approved re-encryption/retention plan is required to migrate them, with rollback, audit, key custody, and verification controls. Do not claim all stored evidence is encrypted at rest until legacy rows have been handled and independently verified.

## Not implemented

- No production cloud KMS adapter or live provider operation; the provider trait must be implemented and operationally configured by deployment.
- No automated legacy plaintext re-encryption or deletion.
- No key rotation worker, key disable/retirement workflow, or cryptographic erasure.
- No external analyst HTTP API, signed cursor, or API-level audit layer.
