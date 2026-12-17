# OpenBao workload authentication and token lifecycle (M18)

## Scope

M18 adds a bounded AppRole authentication client for deployments that do not expose a native workload identity integration. It exchanges externally delivered AppRole credentials for a short-lived OpenBao token, retains the token only in process memory, and exposes explicit renew-self and revoke-self operations.

The preferred production order is:

1. Kubernetes auth for workloads running in Kubernetes, bound to a dedicated service account and narrowly scoped role.
2. JWT/OIDC auth for platforms that issue verifiable workload identity tokens.
3. AppRole only for environments without a stronger native workload identity. Deliver the SecretID through a secret manager or one-time response-wrapping flow; never bake it into images, source, CI logs, or PostgreSQL.

## Runtime contract

- Supply the OpenBao URL, RoleID, and SecretID from the deployment's secret-delivery mechanism. This module does not read environment variables, files, databases, or command-line arguments.
- Remote endpoints require HTTPS. HTTP is accepted only for loopback development.
- Redirects are disabled; URL credentials, query strings, and fragments are rejected.
- Authentication requests have bounded connect and total timeouts.
- Tokens and AppRole credentials are held in `Zeroizing<String>`; token headers are marked sensitive.
- The returned lease uses the server's TTL and renewable flag. The host must renew before expiry with a safety window, replace a token when renewal is unavailable, and fail closed if credentials cannot be refreshed.
- Revoke the token at workload shutdown/retirement. Revocation failure must be observable to the host's security telemetry.
- Never log tokens, SecretIDs, RoleIDs, request bodies, or response bodies.

## Policy requirements

Use a dedicated OpenBao auth role per workload class and tenant boundary. Its attached policy should grant only the minimum required Transit operations on the exact tenant key. Do not grant broad `sys/`, auth administration, key creation/deletion, or wildcard Transit access to the runtime identity. Keep provisioning and rotation credentials separate from runtime credentials.

## Explicit limitations / acceptance gates

- The M18 client currently implements AppRole login, renew-self, and revoke-self. It does not yet implement Kubernetes or JWT/OIDC login.
- Scheduling, jitter, retry/backoff, readiness/liveness integration, and graceful shutdown wiring belong to the host runtime and are not implemented here.
- No SecretID issuance, response wrapping, rotation automation, or auth-role provisioning is implemented.
- No live OpenBao auth endpoint test has been run by this commit. A disposable OpenBao integration test is required before production use.
- This is not production authorization until the M17 trusted tenant resolver, the M16 Transit adapter, and this auth lifecycle are composed with a tenant-scoped policy and independently reviewed.

## Test

Unit tests cover URL transport policy, credential validation, timeout bounds, and server-reported lease metadata. Live auth/renew/revoke verification must use a disposable OpenBao instance and non-production credentials.
