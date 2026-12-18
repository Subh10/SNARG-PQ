# OpenBao Transit deployment profile — M16

## Decision

OpenBao is the first supported self-hosted KMS adapter for SNARG-PQ evidence envelopes. It is a community-governed Vault fork under the Linux Foundation's OpenSSF and is licensed under MPL-2.0. SNARG-PQ integrates through the Transit HTTP API; it does not embed or fork the OpenBao server.

This profile avoids a mandatory managed-cloud KMS service and its per-operation charges. It does not make key management cost-free: operators remain responsible for OpenBao compute, durable storage, backups, HA, TLS, upgrades, monitoring, access reviews, and incident response.

## Cryptographic boundary

- SNARG-PQ generates a fresh 256-bit DEK per evidence receipt and encrypts the evidence locally with AES-256-GCM.
- OpenBao Transit encrypts only the DEK. The returned versioned Transit ciphertext is stored as wrapped_dek; OpenBao does not store the evidence payload.
- The canonical SNARG-PQ evidence AAD (tenant, result, run, grant, resource, key ID, key version) is sent as Transit associated_data on both encrypt and decrypt.
- The adapter is instantiated for one tenant and one Transit key. Its configured tenant identity must match the AAD tenant. Deployments must not share one unrestricted token across tenants.
- The Transit ciphertext version must match the tenant key-registry version. Provision and rotate keys in a controlled workflow that updates the registry only after the Transit key version is verified.
- DEKs and authentication tokens must never be logged, persisted in PostgreSQL, or included in telemetry.

## OpenBao operator bootstrap

Run these commands as a trusted OpenBao operator, not as the application identity:

    bao secrets enable transit
    bao write transit/config/keys disable_upsert=true
    bao write transit/keys/snarg-evidence-tenant-a type=aes256-gcm96

Use a separate Transit key per tenant (or a stricter key-partitioning scheme approved by the security design). Keep keys non-exportable and disallow plaintext backup. Do not grant application identities permission to create keys, rotate keys, change key configuration, export key material, or manage policies.

## Least-privilege application policy

Example policy for one tenant-specific key:

    path "transit/encrypt/snarg-evidence-tenant-a" {
      capabilities = ["update"]
    }

    path "transit/decrypt/snarg-evidence-tenant-a" {
      capabilities = ["update"]
    }

Issue a distinct short-lived token or workload identity per tenant. Do not put a long-lived root token in application configuration. Prefer an OpenBao-supported workload auth method with short TTL and renewal; token acquisition and renewal must be integrated with the deployment identity system before production enablement.

## Network and runtime requirements

- Use HTTPS with certificate verification. The adapter rejects remote plaintext HTTP and URL-embedded credentials.
- HTTP is accepted only for loopback development tests.
- Configure a bounded request timeout (1–30 seconds); the adapter disables redirects and marks the token header sensitive.
- Restrict network access to the OpenBao listener from authorized SNARG-PQ workloads only.
- Configure OpenBao storage with encrypted, access-controlled durable storage and tested backups. For production, deploy HA and monitor seal/unseal state, storage health, audit-device health, and request failures.
- Enable and protect OpenBao audit devices. Treat audit logs as sensitive security records and monitor for denied operations and unusual decrypt volume.

## Rotation and recovery

1. An operator rotates the tenant's Transit key using the protected operator identity.
2. Verify the new Transit key version through the OpenBao key metadata API.
3. Append the corresponding tenant key lifecycle event and activate the matching key version in the SNARG-PQ key registry.
4. New evidence uses the new version; existing wrapped DEKs remain decryptable through the Transit key ring.
5. Rewrap old DEKs only through a separately reviewed migration job. Verify ciphertext, AAD, tenant mapping, and restore procedures before retiring any old key version.

Do not set a minimum decryption version that would make retained evidence unreadable. Do not disable or delete historical key versions while ciphertext still depends on them.

## Current implementation limits

- The Rust adapter implements the Transit encrypt/decrypt boundary, tenant binding, AAD, version-prefix checks, TLS enforcement, bounded requests, and token redaction from HTTP diagnostics.
- Unit tests cover configuration validation and ciphertext-version parsing. A gated live integration test is present at `tests/openbao_transit_integration.rs`; it is ignored by default and requires a disposable OpenBao instance, a pre-created tenant Transit key, and a narrowly scoped token. Its environment variables are `SNARG_OPENBAO_ADDR`, `SNARG_OPENBAO_TOKEN`, `SNARG_OPENBAO_TENANT_ID`, `SNARG_OPENBAO_KEY_NAME`, `SNARG_OPENBAO_KEY_ID` (UUID), and `SNARG_OPENBAO_KEY_VERSION` (positive integer). Run it from this crate with `cargo test --test openbao_transit_integration -- --ignored --nocapture`. Use a disposable test key and token; never use a production root token. The live test still must be executed and its result reviewed. Workload-auth token renewal, tenant key provisioning automation, operator rotation workflow, and production deployment hardening remain acceptance gates.
- The adapter is synchronous and currently configured for one tenant/key per instance; production async service integration and a trusted tenant-to-provider resolver remain follow-up work.
- Historical legacy_plaintext evidence rows are not migrated by this adapter. Keep the M15 warning in force until an audited migration is completed and verified.
- This work does not enable autonomous connector execution or change the platform's dry-run posture.
