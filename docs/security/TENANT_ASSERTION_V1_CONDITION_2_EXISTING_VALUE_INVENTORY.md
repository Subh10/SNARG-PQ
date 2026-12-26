# Tenant Assertion v1 Condition 2 — Existing Value Inventory (Initial)

**Status:** Preliminary repository-source inventory; incomplete and not an owner decision.  
**Review branch:** `security/tenant-assertion-v1-condition-2-text-canonicality`  
**Purpose:** Check whether the proposed key_id and operation_scope grammars are compatible with values currently visible in the inspected Tenant Assertion v1 and identity-authority materials.

## 1. Findings from the inspected sources

| Source | Observed value or behavior | Implication |
|---|---|---|
| `crates/snarg-pq-core/src/tenant_assertion_v1.rs` (blob `9728bead679200b280fdf5a1560dcf528f49186d`) | Positive fixture uses issuer `https://issuer.example`, audience `snarg-pq-postgresql`, key_id `test-key-1`, operation_scope `telemetry.events.read`. | These four sample values fit the proposal's suggested ASCII key-ID and lowercase dotted scope grammars. This is one fixture, not a production inventory. |
| Same Rust codec | key_id and operation_scope are validated only as non-empty valid UTF-8, within 64/128 octets, with NUL rejected. | No field-specific ASCII grammar is enforced by the current codec. |
| `docs/security/PROTECTED_TRANSACTION_BOUND_IDENTITY_VERIFIER_DESIGN.md` | Requires exact operation-scope comparison with the challenge; maps exact scope to one canonical resource/action pair; explicitly prohibits prefix/wildcard scope expansion. | Supports exact matching and no wildcard expansion. It does not enumerate all valid scopes. |
| `experiments/rustls-hybrid-tls13/migrations/postgresql/0015_tenant_membership_authority.sql` (lines 83–89) | Experimental `authority_permissions.operation_scope` CHECK uses `^[a-z][a-z0-9_]*([.][a-z][a-z0-9_]*)+# Tenant Assertion v1 Condition 2 — Existing Value Inventory (Initial)

**Status:** Preliminary repository-source inventory; incomplete and not an owner decision.  
**Review branch:** `security/tenant-assertion-v1-condition-2-text-canonicality`  
**Purpose:** Check whether the proposed key_id and operation_scope grammars are compatible with values currently visible in the inspected Tenant Assertion v1 and identity-authority materials.

## 1. Findings from the inspected sources

| Source | Observed value or behavior | Implication |
|---|---|---|
| `crates/snarg-pq-core/src/tenant_assertion_v1.rs` (blob `9728bead679200b280fdf5a1560dcf528f49186d`) | Positive fixture uses issuer `https://issuer.example`, audience `snarg-pq-postgresql`, key_id `test-key-1`, operation_scope `telemetry.events.read`. | These four sample values fit the proposal's suggested ASCII key-ID and lowercase dotted scope grammars. This is one fixture, not a production inventory. |
| Same Rust codec | key_id and operation_scope are validated only as non-empty valid UTF-8, within 64/128 octets, with NUL rejected. | No field-specific ASCII grammar is enforced by the current codec. |
. | Existing policy schema permits underscores within lowercase ASCII segments and requires at least two dot-separated segments. The original Condition 2 proposal excluded underscores; it has now been corrected to align with this observed constraint. This is experimental migration evidence, not proof of the complete active production vocabulary. |
| Same verifier design | Trust registry is expected to store key ID, issuer, audience, public key, activation/validity and lifecycle metadata; key IDs are lookup selectors only. | Trust-registry design is documented, but this inspected source does not establish a production registry or enumerate deployed key IDs. |
| `docs/security/PRODUCTION_IDENTITY_BROKER_CONTRACT.md` | Broker derives issuer from configuration and audience from fixed configuration; response carries signed assertion, signature, key identifier and metadata. | Issuer/audience/key ID are broker-controlled in the proposed flow, but no complete value catalogue or URI canonicalization profile is stated here. |
| `services/snarg-pq-migrator/migrations/0001_canonical_authority.sql` | Principal issuer and subject columns are `text`, with `length(...)` checks of 1–512; unique key is issuer + subject. | This is not a trust-anchor registry. PostgreSQL `length(text)` counts characters, not UTF-8 octets; these constraints do not by themselves establish byte-limit parity or a byte-exact comparison contract. |

## 2. Preliminary compatibility assessment

- The one observed `key_id` value, `test-key-1`, is compatible with the proposed ASCII grammar.
- The one observed `operation_scope` value, `telemetry.events.read`, is compatible with the proposed lowercase dotted grammar.
- The verifier design explicitly supports exact scope matching and rejects prefix/wildcard expansion.
- The experimental authority migration's existing scope grammar allows underscores inside segments and requires at least one dot separator. The proposal has been revised accordingly; its prior no-underscore grammar must not be used.
- The available evidence is insufficient to claim that every production or historical key ID and operation scope fits the proposed grammars.
- The canonical principals table's issuer/subject columns are not evidence of a trust-anchor registry. Their character-count checks do not establish UTF-8 octet limits.

## 3. Inventory limitations and required follow-up

The repository code-search endpoint returned zero results with `incomplete_results=true` for the attempted repository-scoped `operation_scope` and `key_id` searches. Therefore, absence of additional values cannot be inferred.

Before accepting either proposed ASCII grammar, the owner/reviewer should:
1. Enumerate all configured key IDs from the actual broker configuration and trust-anchor source, without exposing private key material.
2. Enumerate all operation-scope constants, policy rows, API request values, tests, fixtures, and deployment configuration; specifically reconcile all values with the migration's lowercase dotted grammar, including underscores.
3. Classify every observed value as active, historical, test-only, deprecated, or invalid.
4. Confirm no caller-controlled or externally provisioned scope values are expected to use other syntax.
5. Verify the actual PostgreSQL issuer/subject lookup expressions and column collations, and add explicit octet-length checks where required by the approved contract.
6. Publish a deterministic sanitized inventory (values may be redacted only if the exact grammar class and byte length remain verifiable) with provenance and a checksum.

## 4. Recommendation

Retain the key_id ASCII grammar as a **candidate rule only**. For operation_scope, use the migration-aligned grammar as the compatibility candidate, not the earlier no-underscore proposal. Do not approve either rule based solely on the sample fixture or one experimental migration. The next review should complete the configuration/policy inventory and validate byte-exact database identity behavior before Condition 2 is accepted.

**Condition 2 remains OPEN.** This inventory is documentation evidence only; it does not authorize code, schema, migration, grants, deployment, release, or merge changes.


## 5. PostgreSQL issuer/subject comparison and collation review

Reviewed against the canonical migration `services/snarg-pq-migrator/migrations/0001_canonical_authority.sql` (blob `7e5e6a9aad320962bb38c10a9ff6c5e15356b114`) and the broker contract.

### Confirmed from the canonical DDL

- `snarg_control.principals.issuer` and `subject` are PostgreSQL `text NOT NULL` columns.
- Both have `CHECK (length(value) BETWEEN 1 AND 512)`. PostgreSQL `length(text)` measures characters, not UTF-8 octets; these checks do not implement a 512-octet limit.
- `UNIQUE (issuer, subject)` creates the identity-pair uniqueness constraint using the columns' inherited collations and the default B-tree operator class. The migration does not specify `COLLATE` on either column or on the constraint/index.
- `guard_principal_lifecycle()` rejects changes using `NEW.issuer IS DISTINCT FROM OLD.issuer` and the equivalent subject expression. These comparisons likewise inherit the column collation semantics.
- The migration does not contain a principal-resolution SELECT/API. The broker contract says stable issuer + subject is the principal key, but explicitly describes a design contract and states that no production broker is implemented.

### What this proves — and what it does not

The schema enforces uniqueness under the effective collation semantics of the database where the migration is installed. It does **not** pin a bytewise identity contract independently of deployment configuration. The DDL does not declare a nondeterministic collation, but it also does not name or assert the effective database/column collation or its determinism. Therefore this repository review cannot certify the runtime comparison behavior of every deployment.

The repository's experimental workload-identity repository performs tenant/environment-scoped equality predicates over its own DNS SAN and registry fields. That is a separate experimental workload-certificate registry, not the canonical `snarg_control.principals` issuer/subject lookup, and must not be treated as proof of the latter's semantics.

### Required evidence before Condition 2 can close

1. For each supported PostgreSQL 16/17 deployment profile, capture `pg_database.datcollate`, `datctype`, locale provider, and the effective `pg_collation.collisdeterministic` for the database default and the actual issuer/subject column collations.
2. Inspect `pg_attribute.attcollation`, `pg_collation`, `pg_index.indcollation`, and `pg_opclass` for the deployed principal unique index; record the exact resolved collation and operator class.
3. Identify and review the actual production principal-resolution query when a broker implementation exists. Confirm no `lower()`, `citext`, normalization, trimming, URI rewriting, or locale-sensitive transformations are applied before lookup.
4. Add PG16/17 conformance tests for byte-distinct identifiers: case variants, NFC/NFD, composed/decomposed characters, and visually confusable characters. Verify both uniqueness behavior and lookup behavior under every supported deployment profile.
5. If the protocol owner requires byte-exact identity, explicitly select and test a bytewise comparison profile (rather than relying on an unspecified database default) before authorizing any schema migration. Do not change production DDL as part of this inventory task.

**Assessment:** canonical DDL establishes an issuer/subject uniqueness pair, but exact-byte deployment semantics and the actual production lookup path are not yet evidenced. The broker contract remains design-only. Condition 2 remains OPEN; no production changes are authorized.
