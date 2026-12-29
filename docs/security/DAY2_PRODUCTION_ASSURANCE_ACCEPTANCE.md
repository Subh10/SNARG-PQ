# SNARG-PQ Day 2 production-assurance gate

**Status:** required acceptance plan; not evidence of production acceptance. This document is a release gate for the candidate audit exporter and protected security-asset API introduced by the preceding integration slice.

No production credentials, database grants, archive bucket, OpenBao key, migration execution, or deployment are authorized by this document.

## Exit rule

The Day 2 production-assurance gate is **not passed** until every mandatory gate below has a retained evidence bundle, an independently reviewed result, and an explicit release approval. A green GitHub Actions run proves only the code checks executed by that workflow; it does not prove provider behavior, production identity configuration, recovery, or operational readiness.

## Gate A — provider-backed identity and protected-operation acceptance

Run only in an isolated, disposable PostgreSQL 16 and 17 environment with a real test OIDC issuer/JWKS and a disposable OpenBao Transit key. Never use production tenants or production signing material.

Required scenarios:

1. Valid issuer, audience, kid, signature, expiry, subject, tenant, actor type, and canonical membership-version claim are accepted.
2. Wrong issuer/audience, unknown kid, malformed JWKS, unsupported/symmetric algorithm, expired token, malformed claims, and invalid signature are denied.
3. Cross-tenant asset read and write are denied; no resource data leaks in response bodies.
4. Stale membership version, revoked membership, removed permission, and concurrent revocation are denied according to the database authority lock/serialization contract.
5. Replayed, expired, wrong-scope, wrong-transaction, wrong-backend, or modified Tenant Assertions are rejected.
6. Successful create/read operations produce the corresponding authorization decision and audit/outbox event in the same top-level transaction.
7. Injected protected-resource, audit, outbox, signer, and commit failures produce no partial protected write. A committed denial retains its decision/audit evidence; a rolled-back operation leaves no partial state.
8. Runtime database identity cannot read or mutate protected tables directly and can execute only the specifically reviewed API functions.

Capture test fixture identifiers, sanitized request/response status, SQL assertions, transaction outcome, database version, issuer/JWKS thumbprint, Transit key version, test commit SHA, and test timestamps. Never include bearer tokens, private keys, raw nonces, database URLs, or OpenBao tokens.

## Gate B — independent archive provider acceptance

Use the exact S3-compatible provider and bucket configuration proposed for deployment. A local emulator or mocked S3 API is useful for unit tests but is not a substitute for this gate.

1. Verify bucket versioning and Object Lock were enabled at bucket creation.
2. Verify an event batch and its signed checkpoint are stored with Object Lock COMPLIANCE mode and at least 365 days of retention, using provider-returned HEAD metadata.
3. Verify the archive account and retention administrators are separate from PostgreSQL administration.
4. Verify TLS-only access and deny-delete/deny-retention-bypass policy behavior using a non-production test principal.
5. Verify read-after-write, deterministic object keys, duplicate retry behavior, and immutable overwrite/delete denial.
6. Verify the exporter does not acknowledge a claimed batch if either object upload, HEAD verification, checkpoint signing, or database acknowledgement fails.
7. Verify an acknowledgement timeout/retry is safe: the same immutable object content can be observed again and the database fencing protocol prevents stale lease acknowledgement.
8. Verify a provider outage causes bounded retries, no event skip, and an operational alert.

Capture bucket configuration export, sanitized policy evaluation, object version IDs, object-lock mode and retention timestamps, checkpoint signature verification result, batch digest, event sequence range, and exporter commit SHA.

## Gate C — restore and reconciliation drill

Perform this drill in a clean isolated recovery environment using only the independent archive and the documented verification key path.

1. Restore a selected stream from its first archived batch through a chosen terminal checkpoint without consulting the source audit/outbox tables.
2. Verify every checkpoint signature through OpenBao Transit verification (or the formally approved offline public-key verification path).
3. Verify each batch digest, stream identity, first/last sequence, event count, and previous-checkpoint digest link.
4. Verify sequence continuity; any missing, duplicated, reordered, malformed, or cross-stream event fails closed.
5. Compare the restored terminal checkpoint and sequence with an independently queried source watermark. Record and explain any lag; do not silently repair or skip events.
6. Simulate a missing batch, missing checkpoint, altered payload, invalid signature, wrong stream ID, and broken previous-checkpoint link. Each must produce a hard failure and an alert.
7. Demonstrate recovery from an exporter outage and an expired lease without event loss or stale acknowledgement.
8. Preserve a signed recovery report and a digest of the restored evidence set.

A restore drill is successful only when the independent copy can be validated and reconstructed without trusting the primary PostgreSQL administrator or mutable primary audit tables.

## Gate D — retention attestation and signing-key lifecycle

- Verify every sampled batch and checkpoint has provider-confirmed COMPLIANCE retention of at least 365 days from its own write.
- Verify a scheduled attestation can enumerate archive objects, detect missing/shortened retention, and emit an alert without changing objects.
- Verify key rotation with distinct key IDs during overlap. Preserve verification capability for historical checkpoints after signing-key rotation.
- Verify key revocation, certificate expiry/revocation, and issuer/JWKS rotation behavior in a disposable environment.
- Record the retention policy, attestation output, key IDs/versions, overlap interval, and independent reviewer.

## Gate E — runtime and operational hardening

The current candidate has known pre-production gaps that must be closed or explicitly risk-accepted before production:

- Add a bounded, rotation-aware JWKS cache with safe refresh and unknown-kid handling; avoid fetching the JWKS document on every request.
- Add request rate limits, bounded body sizes, concurrency limits, and abuse controls for protected endpoints and the assertion broker.
- Add structured security telemetry and alert delivery for exporter failures, repeated authorization denials, archive retention failures, signer failures, and lagging outbox streams. Never log credentials, raw tokens, signatures containing sensitive payload material, or raw nonces.
- Define and test exporter certificate renewal/revocation SLOs, process restart behavior, graceful shutdown, health/readiness checks, and bounded backoff.
- Define deployment isolation for tenant streams and the system stream. The current exporter process selects one stream per instance; do not run a shared multi-tenant worker without a separately reviewed scheduler and isolation design.
- Review dependency/SBOM provenance, image digest pinning, least-privilege workload identity, secret rotation, network egress policy, backup, and incident response procedures.

## Gate F — migration and privilege approval

Before any production execution:

1. Review the complete candidate migration set and exact checksums.
2. Run clean-install, rerun, checksum-drift, rollback, concurrent-runner, lock-timeout, cancellation, and wrong-role tests against PostgreSQL 16 and 17.
3. Provision NOLOGIN owner roles and the dedicated migration identity through a separately controlled bootstrap process.
4. Review exact schema/table/function privileges for runtime, assertion broker, exporter, and migration identities. No runtime membership in owner roles; no PUBLIC execution.
5. Provision the OIDC issuer, trust anchor, OpenBao Transit key, PostgreSQL identities, archive bucket, and workload credentials through the approved secret/identity process.
6. Produce a deployment attestation containing artifact digest, migration checksums, runner identity, target environment, approval reference, and resulting migration version.

No migration, role grant, production secret, or deployment may be created by the acceptance workflow itself.

## Evidence bundle format

Store one immutable evidence bundle per acceptance run with:

- run ID, UTC start/end, environment identifier, PostgreSQL version, provider name/region, and test commit SHA;
- scenario ID and pass/fail result for every numbered test;
- sanitized logs and machine-readable assertions;
- archive bucket/versioning/Object Lock configuration and object version metadata;
- batch and checkpoint digests, signature verification result, stream sequence range, and retention deadlines;
- restore/reconciliation report and source-watermark comparison;
- certificate/JWKS/Transit key identifiers and rotation evidence (never secret material);
- reviewer identity, review timestamp, exceptions, and explicit approval decision.

## Current disposition

| Area | Disposition |
|---|---|
| Exporter and protected-resource candidate code | Implemented in preceding PR; exact-head CI passed |
| Disposable CI compilation/unit and existing PostgreSQL acceptance | Passed for the recorded commit only |
| Real OIDC/JWKS + OpenBao protected-operation acceptance | Not yet evidenced |
| Real S3-compatible Object Lock provider acceptance | Not yet evidenced |
| Independent restore/reconciliation drill | Not implemented / not evidenced |
| Retention attestation and alert delivery | Not implemented / not evidenced |
| Runtime JWKS caching, rate controls, operational alerts | Not yet production-hardened |
| Production roles, credentials, migrations, deployment | Not provisioned or authorized |

**Release decision: BLOCKED** until Gates A–F are evidenced, reviewed, and explicitly approved.
