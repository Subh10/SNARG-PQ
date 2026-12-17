# M12 — Guarded read-only evidence result contract

## Status

Initial database boundary on the M11 integration line. This is an experimental
contract, not a production deployment or a completed evidence-ingestion service.

## Data contract

Migration `0020_guarded_evidence_result_ingestion.sql` adds
`aegis_authority.orchestration_evidence_results`:

- Stores only sanitized text, its SHA-256 digest, source-content digest, byte
  counts, redaction count, resource path, and immutable authorization references.
- Caps source and sanitized payload sizes at 256 KiB and rejects a payload whose
  UTF-8 byte length or sanitized digest does not match the submitted metadata.
- Binds every result to the exact tenant-scoped dispatch intent, run, connector
  grant, fencing token, proposal digest, and resource prefix.
- Requires the authenticated PostgreSQL LOGIN that owns the live lease and
  connector grant; rejects expired or revoked grants and inactive/non-dry-run
  workflows.
- Uses forced row-level security backed by the trusted
  `aegis_authority.current_tenant_id()` resolver.
- Enforces append-only rows and tenant-scoped idempotency.

## Explicit limitations

- The source digest is metadata from the confined reader; the database does not
  possess the original bytes and therefore cannot independently recompute it.
- This migration does not perform filesystem reads, connector dispatch, network
  calls, notifications, SIEM export, or external remediation.
- A database receipt is not proof that an external system accepted or acted on
  anything. No write-capable connector or autonomous response is enabled.
- Application integration must revalidate authorization immediately before
  persistence and must treat any timeout, revocation, lease loss, digest
  mismatch, or database error as a failed read with no success receipt.
- Retention, encryption-at-rest/key management, pagination, analyst-facing
  retrieval API, and independent security review remain separate gates.

## Acceptance tests required before M12 completion

1. Apply migration after 0019 in disposable PostgreSQL.
2. Insert a bounded sanitized receipt using a live authorized worker and exact
   dispatch intent.
3. Reject payload digest/length mismatch, expired lease, stale fencing token,
   mismatched intent, expired/revoked grant, and resource-prefix escape. The
   disposable SQL fixture changes expiry state only while the relevant upstream
   append-only/lease-transition trigger is temporarily disabled; the M12 receipt
   validation trigger remains enabled for each rejection assertion.
4. Prove tenant B cannot read tenant A results, including after spoofing
   `snarg.tenant_id`.
5. Reject UPDATE and DELETE; reject duplicate tenant-scoped idempotency keys.
6. Verify no raw source payload or credential value appears in persisted result
   fields or audit metadata, including mixed-case markers, CRLF input, multiple
   credential markers on one line, and the `secret=`, `token=`, and `password=` forms.
