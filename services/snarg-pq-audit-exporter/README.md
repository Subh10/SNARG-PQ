# SNARG-PQ independent audit exporter

This process is the external delivery boundary for migration 0009. It consumes the existing ordered, lease-fenced database API; it does not read source audit tables directly and does not grant itself PostgreSQL privileges.

## Delivery protocol

1. Connect to PostgreSQL using TLS hostname verification and a client certificate. The certificate must map to the dedicated `snarg_audit_exporter` login provisioned by a separately approved deployment procedure.
2. Claim at most 100 contiguous events from one tenant stream using `claim_authority_audit_outbox_v1`.
3. Project only the event envelope into the archive format. Database lease tokens, generations, and lease deadlines are deliberately excluded.
4. Canonically serialize the ordered event projection, hash it with SHA-256, chain it to the prior externally stored checkpoint, and ask OpenBao Transit to sign the checkpoint. The signing private key remains in OpenBao.
5. Upload the event batch and signed checkpoint to the configured S3-compatible endpoint with Object Lock **COMPLIANCE** retention.
6. Acknowledge the exact event IDs, lease generations, and token only after both immutable writes succeed. Any error leaves the batch unacknowledged so the database lease can expire and be reclaimed.

The exporter verifies the previous checkpoint signature with OpenBao before extending the chain. Missing, malformed, or invalid prior checkpoints fail closed. Batch objects use deterministic stream/sequence keys and deterministic event content; checkpoints are independently signed and stored by stream and terminal sequence.

## Required deployment configuration

| Variable | Purpose |
|---|---|
| `SNARG_AUDIT_DATABASE_URL` | PostgreSQL URL; never logged |
| `SNARG_AUDIT_DATABASE_CA` | PostgreSQL CA bundle |
| `SNARG_AUDIT_DATABASE_CLIENT_CERT` | Short-lived OpenBao-issued client certificate |
| `SNARG_AUDIT_DATABASE_CLIENT_KEY` | Workload-held client private key |
| `SNARG_AUDIT_ARCHIVE_BUCKET` | Dedicated archive bucket with versioning and Object Lock enabled |
| `SNARG_AUDIT_ARCHIVE_ENDPOINT` | HTTPS S3-compatible endpoint |
| `SNARG_AUDIT_ARCHIVE_REGION` | S3 signing region |
| `SNARG_AUDIT_RETENTION_DAYS` | Minimum 365 days; longer values are supported |
| `SNARG_AUDIT_OPENBAO_ADDR` | HTTPS OpenBao address |
| `SNARG_AUDIT_OPENBAO_TOKEN` | Narrow token limited to sign/verify on one Transit key |
| `SNARG_AUDIT_OPENBAO_TRANSIT_KEY` | Transit signing key name |
| `SNARG_AUDIT_STREAM_KIND` | `tenant` or `system`; explicitly selects tenant or system event stream |
| `SNARG_AUDIT_STREAM_TENANT` | Required only when stream kind is `tenant`; tenant identifier for this isolated exporter instance |

The S3 bucket must have Object Lock enabled at creation, versioning enabled, and a bucket policy that denies non-TLS access and unauthorized deletion or retention bypass. The process applies Compliance retention on every object write and performs a HEAD read to verify the server-applied Compliance mode and retention deadline before acknowledgement; a failed or shortened Object Lock write is not acknowledged. The storage account and its retention administrators must be independent of PostgreSQL administrators.

OpenBao policy should allow only Transit sign and verify operations for the configured key. Do not grant key export, key deletion, key rotation, or general administrative capabilities to the exporter token. Issue the token and client certificate through workload identity; do not store them in the repository or container image.

## Operational limitations / acceptance still required

- This is a deployable candidate service, not evidence that an archive bucket, OpenBao key, certificate, or production exporter login exists.
- The current process is configured for one tenant stream per instance; set `SNARG_AUDIT_STREAM_KIND=system` for the independent system-event stream. For tenant streams set `SNARG_AUDIT_STREAM_KIND=tenant` and provide `SNARG_AUDIT_STREAM_TENANT`. Deploy one isolated workload per tenant stream or add a separately reviewed scheduler before broad rollout.
- The service does not yet implement archive restore/reconciliation, a retention attestation job, alert delivery, or a measured certificate-revocation SLO.
- S3-compatible providers differ. The chosen provider must pass Object Lock Compliance, versioning, read-after-write, signature verification, outage/retry, and restore drills before production approval.
- No production credentials, roles, grants, migrations, or deployment are created by this repository change.


## Independent verification, retention attestation, and restore

The same binary supports three explicit commands:

- `snarg-pq-audit-exporter export` (default): continuously claims, archives, and acknowledges batches.
- `snarg-pq-audit-exporter verify <stream-id>`: lists the complete checkpoint prefix, orders checkpoints numerically, verifies every OpenBao Transit signature, verifies each event batch digest and stream/sequence envelope, validates the complete previous-checkpoint hash chain, and HEAD-checks Compliance Object Lock on both batch and checkpoint objects. It emits a JSON attestation report and exits non-zero on any missing, malformed, gapped, unsigned, altered, or insufficiently retained object.
- `snarg-pq-audit-exporter restore <stream-id> <output.ndjson>`: performs the same full-stream verification first, then writes verified event envelopes as NDJSON. It refuses to overwrite an existing output file. Restore output is not produced when verification fails.

The signed checkpoint's `retention_until` is the expected deadline for both paired objects. Attestation checks that the provider-applied Compliance deadline is at least that signed deadline and that the signed deadline was at least 365 days after the checkpoint's event time. It does not incorrectly require a full additional 365 days to remain on an older, correctly retained object.

Batch digests use recursively key-sorted canonical JSON for both writing and verification. This avoids digest instability caused by serializing a typed Rust struct in declaration order and later serializing parsed JSON maps in key order.

Run `verify` on a separately administered recovery identity with read/list/head and Transit verify permissions only. Run `restore` to a new, access-controlled destination. The command does not write back to PostgreSQL, repair source rows, or silently skip damaged events. Provider-backed acceptance, recovery drills, monitoring/alert delivery, and independent custody of the archive account remain deployment gates.
