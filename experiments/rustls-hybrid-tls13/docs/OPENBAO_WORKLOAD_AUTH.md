# OpenBao workload authentication

## M18 — AppRole fallback

The AppRole client exchanges externally delivered RoleID/SecretID credentials for a short-lived OpenBao token. It retains credentials and tokens only in zeroizing process memory and exposes explicit renew-self and revoke-self operations.

## M21 — Kubernetes workload identity

M21 adds an OpenBao Kubernetes auth client. The host supplies the projected Kubernetes ServiceAccount JWT and the configured OpenBao auth role. The client exchanges that JWT at `auth/kubernetes/login`, retains the resulting short-lived token in zeroizing memory, and exposes explicit renew-self and revoke-self operations.

The module intentionally does not read a token file, call the Kubernetes API, inspect environment variables, or mount a service-account volume. This keeps token acquisition and refresh under the orchestrator's control and allows deployments to provide projected, audience-bound, short-lived tokens. The host must refresh the projected JWT before its expiry and construct a replacement auth client/session; OpenBao token renewal does not renew the Kubernetes JWT.

## Runtime and security contract

- Prefer a dedicated Kubernetes ServiceAccount per workload class and tenant boundary.
- Configure the OpenBao Kubernetes auth role with exact bound service-account names, namespaces, audiences, and narrowly scoped policies.
- Use short-lived projected tokens with an explicit audience intended for OpenBao; do not use broad default tokens.
- Remote OpenBao endpoints require HTTPS. HTTP is accepted only for loopback development.
- Redirects are disabled; URL credentials, query strings, and fragments are rejected.
- Authentication requests have bounded connect and total timeouts.
- Projected JWTs and OpenBao tokens are held in `Zeroizing<String>`; token headers are marked sensitive.
- The host must renew OpenBao tokens before expiry with a safety window, refresh the Kubernetes JWT independently, and fail closed if either renewal path fails.
- Revoke OpenBao tokens at workload shutdown/retirement. Revocation failure must be observable to security telemetry.
- Never log JWTs, OpenBao tokens, request bodies, or response bodies.

## Policy requirements

Use a dedicated OpenBao auth role per workload class and tenant boundary. Its attached policy should grant only the minimum required Transit operations on the exact tenant key. Do not grant broad `sys/`, auth administration, key creation/deletion, or wildcard Transit access to runtime identities. Keep provisioning credentials separate from runtime credentials.

## Acceptance gates and limitations

- M21 implements Kubernetes JWT exchange and explicit OpenBao token renewal/revocation. It does not configure the Kubernetes auth mount, create roles, or manage Kubernetes ServiceAccounts.
- The host must obtain and refresh projected JWTs; no filesystem watcher, scheduler, jitter/backoff, readiness/liveness integration, or graceful-shutdown wiring is included.
- Unit tests cover URL transport policy, identity validation, timeout bounds, and server-reported lease metadata. A live disposable Kubernetes-auth integration test and cluster-level audience/issuer/CA configuration validation remain required before production use.
- AppRole remains available as a fallback for environments without native workload identity.
- No autonomous connector execution or external side effects are enabled by this change.
