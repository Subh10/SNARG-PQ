# Tenant Evidence Envelope Encryption — M15

## Scope

M15 begins the tenant-scoped key-management control plane for evidence encryption at rest. PostgreSQL stores external KMS key references and immutable lifecycle events only; it never stores raw key material.

Supported provider identifiers are AWS KMS, Azure Key Vault, Google Cloud KMS, Vault Transit, and an explicitly managed external KMS. A registered key reference is metadata, not proof that a provider is reachable or correctly configured.

## Security invariants

- Key records are tenant-scoped and protected by forced RLS using `aegis_authority.current_tenant_id()`; caller-controlled GUCs are not identity.
- A dedicated retention/key operator capability is required for key registration and lifecycle events.
- At most one key version per tenant may be marked active.
- Key lifecycle events are append-only and actor-bound to PostgreSQL `session_user`.
- No DEK, KEK, plaintext secret, cloud credential, or provider response is persisted in this schema.
- No automatic key rotation, key deletion, unwrap operation, or KMS network call is implemented by this migration.

## Important implementation boundary

M12 currently persists sanitized evidence in `sanitized_payload` as plaintext text. M15 must not be represented as completing encryption at rest until a subsequent change introduces application-side authenticated envelope encryption, stores ciphertext plus nonce/tag and wrapped-DEK metadata, verifies authenticated associated data bound to tenant/result/resource, and removes plaintext payload persistence for new writes. Existing records need an explicit migration/retention plan; silent in-place conversion is not part of this foundation.

The next M15 implementation gate is a Rust envelope-encryption adapter with a provider trait, authenticated encryption, bounded ciphertext storage, and tests for tenant/context substitution, tampering, wrong key version, rotation compatibility, and plaintext absence. Production KMS adapters and operational key custody remain provider-specific deployment work.

## Not implemented

- No claim of encrypted evidence payloads.
- No cloud KMS adapter or live key operation.
- No DEK generation/wrapping/unwrapping.
- No key rotation worker or cryptographic erasure.
- No change to M12 evidence retrieval behavior.
