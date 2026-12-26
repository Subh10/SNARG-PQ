# Tenant Assertion v1 Condition 2 — Existing Value Inventory

**Status:** Preliminary repository-source inventory; incomplete and not an owner decision.  
**Review branch:** `security/tenant-assertion-v1-condition-2-text-canonicality`  
**Purpose:** Reconcile the proposed text-field profile with the current candidate codec, PostgreSQL identity schema, and available fixtures.

## 1. Current repository evidence

| Source | Confirmed observation | Limit |
|---|---|---|
| `crates/snarg-pq-core/src/tenant_assertion_v1.rs`, PR #283 | Candidate encoder and decoder enforce ASCII `key_id` grammar `[A-Za-z0-9][A-Za-z0-9._:-]{0,63}` and lowercase dotted `operation_scope` segments; underscores are permitted after the first character; at least two segments are required. | This is candidate implementation evidence, not protocol-owner approval or a complete deployed-value inventory. |
| PR #283 tests | Positive examples include `test-key-1`, `Key.A_1:beta`, `telemetry.events.read`, and `tenant_admin.membership_revoke`; negative cases cover Unicode, invalid separators, whitespace, uppercase scope segments, and invalid segment starts. | Unit tests do not enumerate active broker configuration or all historical policy rows. |
| PR #274 tests | Rust codec round-trips NFC/NFD-distinct opaque values, preserves whitespace, and keeps URI-looking issuer variants byte-distinct. | These tests are on a separate open branch and their comment must not imply Condition 2 has been approved. |
| `services/snarg-pq-migrator/migrations/0001_canonical_authority.sql`, PR #276 | Tenant ID uses `text COLLATE "C"` and 1–128 UTF-8 octets; principal issuer uses `text COLLATE "C"` and 1–128 octets; subject uses `text COLLATE "C"` and 1–256 octets. Database encoding is required to be UTF8. | Fresh-install schema candidate only; no deployed-database catalog evidence, upgrade path, or production principal-resolution API is established here. |
| PR #276 PostgreSQL tests | Tests distinct case, NFC/NFD, and whitespace tenant IDs; distinct issuer/subject byte pairs; and byte-length boundaries. | Tests use the migration test harness and do not establish a production broker-to-database lookup path. |
| `docs/security/PROTECTED_TRANSACTION_BOUND_IDENTITY_VERIFIER_DESIGN.md` | Requires exact operation-scope comparison and prohibits prefix/wildcard scope expansion. | Does not enumerate all valid deployed scopes. |
| `experiments/rustls-hybrid-tls13/migrations/postgresql/0015_tenant_membership_authority.sql` | Experimental policy CHECK uses lowercase dotted segments with underscores permitted after each segment's first lowercase letter. | Experimental schema is compatibility evidence, not a production vocabulary inventory. |

## 2. Preliminary compatibility assessment

- The candidate `key_id` grammar is enforced by PR #283, but actual configured key IDs have not been inventoried.
- The candidate `operation_scope` grammar is aligned with the inspected experimental policy CHECK and PR #283 tests, but all active, historical, and externally provisioned scope values have not been enumerated.
- The Rust tests provide useful evidence that opaque UTF-8 values are not normalized or rewritten by the codec.
- PR #276 provides a byte-exact PostgreSQL schema candidate for tenant IDs and principal issuer/subject values. It does not prove deployed catalog state or a live broker lookup implementation.
- The trust-anchor registry remains a separate design concern; no production registry or complete key-ID catalogue is established by these sources.

## 3. Required follow-up before Condition 2 can close

1. Enumerate configured key IDs from the actual broker configuration and trust-anchor source, without exposing private key material.
2. Enumerate operation-scope constants, policy rows, API request values, tests, fixtures, and deployment configuration. Classify each as active, historical, test-only, deprecated, or invalid.
3. Verify broker, Rust, PostgreSQL verifier, and trust-registry comparison semantics against the same field-specific table.
4. For supported PostgreSQL 16/17 deployment profiles, inspect actual column/index collations and operator classes, and test exact lookup behavior. PR #276's candidate migration tests are not deployed-catalog evidence.
5. Review the eventual broker's principal-resolution query for normalization, trimming, case folding, URI rewriting, `citext`, or other transformations.
6. Publish a deterministic sanitized inventory with provenance and checksum.

## 4. Recommendation and gate

Retain both ASCII grammars as **candidate rules** pending protocol-owner approval and complete vocabulary inventory. Retain exact-byte semantics for opaque fields as a candidate profile pending review of cross-component behavior and deployed lookup evidence.

**Condition 2 remains OPEN.** This inventory is documentation evidence only. It authorizes no production parser/signer/verifier behavior, schema or migration changes, grants, deployment, release, merge, or default-branch changes.
