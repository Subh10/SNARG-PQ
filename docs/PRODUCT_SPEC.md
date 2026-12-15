# SNARG-PQ — Product Specification

**Status:** Strategic product objective with phased implementation; released capability status is stated separately below.  
**Product objective:** Build a unified platform with the combined strategic utility of SandboxAQ, Corma and Torq, designed from the ground up for sovereign institutions and large enterprises.  
**Strategic pillars:** Active telemetry and agentic-threat defense; AI-assisted application security; enterprise asset/security governance; approval-controlled security automation; cryptographic intelligence and post-quantum readiness.  
**Currently released wedge:** Evidence-based Rust cryptographic dependency inventory Action and Discover CLI.

The named products are strategic reference points for categories of utility, not a representation of affiliation, endorsement, copied implementation, or current feature parity. SNARG-PQ's differentiation is the integration of these capabilities with cryptographic/PQC intelligence and sovereignty-first architecture.

## 1. Problem and target user

Security and platform engineering teams need a repeatable way to answer:
- Which cryptography-related packages are declared or resolved in our Rust repositories?
- Which repositories and applications contain evidence of cryptographic API references?
- What evidence supports each finding, and what does that evidence not prove?
- How has the inventory changed between scans?

The initial buyer/user is a product-security, application-security, or platform-security lead responsible for multiple Rust repositories. The first version optimizes for a trustworthy inventory and review workflow, not a broad enterprise dashboard.

## 2. Product promise

SNARG-PQ's objective is to build a unified platform with the combined strategic utility of SandboxAQ, Corma and Torq for sovereign institutions and large enterprises. The strategic platform spans active telemetry and agentic-threat defense, AI-assisted AppSec, asset/security governance, approval-controlled automation, and cryptographic/PQC intelligence. These vendor references define categories of strategic utility, not current feature parity. The Rust cryptographic inventory Action and Discover CLI are the currently released product wedge; broader capabilities must be described as implemented only when their code and validation evidence are present.

It does not claim that a repository is quantum-safe, vulnerable, compliant, or using a dependency at runtime.

## 3. Evidence taxonomy

Every finding must carry exactly one primary evidence type:

| Evidence type | Meaning | Does not establish |
|---|---|---|
| `manifest-declaration` | Package is declared in Cargo.toml | Resolved version, build inclusion, or runtime use |
| `lockfile-package` | Package/version appears in Cargo.lock | That application code invokes it |
| `source-api-reference` | Supported cryptographic API path or call syntax appears in parsed source | Reachability, successful execution, or runtime use |
| `runtime-observation` | A separately designed runtime sensor observed an event | All possible runtime paths or complete coverage |
| `independently-verified` | A documented external verification process corroborated a claim | Any scope beyond the verification record |

The currently available scanner supports manifest and lockfile evidence plus a bounded lexical Rust crate-path reference scanner. Runtime telemetry, behavioral correlation and independent verification require separate implementations and evidence.

Confidence must be tied to evidence type and measured analyzer behavior. Do not invent numeric confidence percentages before precision/recall evaluation on a labelled corpus.

### Current implementation checkpoint

The current repository includes a local `aegis-pq-discover` CLI. It reads the root `Cargo.lock` when present, otherwise the root `Cargo.toml` and bounded workspace member manifests, and emits the current version-1 evidence JSON to stdout. It does not execute Cargo or project code. The CLI applies a bundled registry (`2026.12.0`) with exact package-name rules, stable rule IDs, and source references. Unknown names remain explicitly `unclassified`; a match is dependency-name evidence only, not proof of runtime use or algorithm configuration.

Without a lockfile, the CLI enumerates explicit workspace member paths and one-level trailing-wildcard patterns, applies workspace dependency inheritance (`workspace = true`), and reads normal, development, build, and target-specific dependency declarations. Excluded members are skipped. Discovery is bounded to 2,000 members and 4 MiB per manifest; complex glob patterns are not supported. With a lockfile, the CLI identifies workspace package roots from their manifests and traverses Cargo.lock dependency edges, reporting reachable package nodes as direct or transitive by shortest graph distance. It skips ambiguous dependency references rather than guessing. Cargo.lock does not preserve dependency kind, so development/build/target distinctions cannot be recovered from this evidence; packages remain unknown-scope when workspace roots cannot be identified. The CLI additionally scans bounded `.rs` files for recognized crate-root paths, masks comments and string literals, and records source file/line references as `source-api-reference` evidence. This lexical scan does not resolve `use` aliases, macros, re-exports, type-checking, call reachability, or runtime execution; it is not a complete Rust parser. The current JSON is an initial internal evidence envelope, not yet a validated CBOM or SARIF export. A hand-labelled regression corpus records 14 true positives, 8 true negatives, and one known false positive caused by a nested module sharing a recognized crate-root name (fixture-only precision 93.3%, recall 100%). A second regression set uses pinned, attributed excerpts from public Rust repositories for ML-DSA, ML-KEM, RSA, and X25519, plus a documentation-comment-only negative case; see `docs/source-scanner-benchmark.md`. It is still a small excerpt corpus, not a representative ecosystem benchmark. These small-fixture metrics are regression indicators only, not real-world accuracy estimates; broader labelled repositories are required before any confidence claim.

## 4. MVP scope

### Included

1. Hardened Cargo.lock and Cargo.toml inventory.
2. Explicit and versioned cryptographic package registry with rule provenance.
3. Direct, transitive, and manifest-only distinctions where the input supports them.
4. Stable finding identifiers and deterministic JSON.
5. Evidence references: input file, package name/version, dependency scope, and rule ID.
6. Reproducible scan metadata: scanner version, registry version, timestamp, scope and configuration.
7. Before/after inventory comparison.
8. Local command-line execution and GitHub Actions integration.
9. CBOM-compatible JSON export after mapping is validated against the chosen schema.
10. SARIF export only for findings with defensible rule semantics and locations.

### Explicitly excluded from the first MVP

- Runtime-use claims or instrumentation.
- Full interprocedural data-flow or reachability claims.
- Automated source-code algorithm replacement.
- Automatic changes to production TLS, PKI or cryptographic configuration.
- Key or secret collection.
- Hosted multi-tenant SaaS until data-handling and isolation controls are ready.
- PKI/HSM/KMS write operations.
- Compliance certification or a quantum-safety verdict.

## 5. Finding contract

The next major report contract should be versioned independently from the current Action's schema v1. A future finding should include:

- `finding_id`: deterministic identifier derived from normalized rule, evidence location and subject.
- `rule_id` and `registry_version`.
- `evidence_type` and a human-readable evidence explanation.
- `subject`: package/library/algorithm identifier where known.
- `version`: resolved version or an explicit unresolved marker.
- `dependency_scope`: direct, transitive, development, build, target-specific, or unknown.
- `repository_path` and source line/column when applicable.
- `dependency_path` when a resolved graph is available.
- `limitations`: claim-specific caveats.
- `first_seen`, `last_seen`, and scan reference when persisted history exists.

Keep current v0.1.0 Action outputs and JSON schema v1 intact. Introduce a v2 report additively, with migration and compatibility tests.

## 6. Classification registry

The registry must be explicit, reviewed, versioned and provenance-backed. Each rule should include:

- Stable rule identifier.
- Canonical package or API identifier.
- Classification (PQC, classical public-key, symmetric, hash, signature, KEM, certificate/PKI, unknown).
- Standards mapping, where justified.
- Evidence matching strategy.
- Rule source URL/reference and review date.
- Known false-positive and false-negative limitations.

A package-name match is not an algorithm-use claim. Unknown packages should remain unclassified rather than being silently labelled safe or unsafe.

### Initial registry implementation checkpoint

The first bundled registry is deliberately narrow and includes exact-name rules for `ml-kem`, `ml-dsa`, `slh-dsa`, `fips203`, `libcrux-ml-kem`, `libcrux-ml-dsa`, selected `pqcrypto-` crates, and selected classical public-key crates (`rsa`, `ed25519-dalek`, `x25519-dalek`, `p256`, `p384`, `p521`, `k256`, and `curve25519-dalek`). Each rule carries a stable ID and upstream package/project reference. The registry version is `2026.12.0`.

This is an initial allowlist, not a complete catalogue or a security verdict. Package names can be aliases, wrappers, unused optional dependencies, or feature-gated components. The rule does not claim that an algorithm is invoked, enabled, correctly configured, or quantum-safe. Unknown packages and substring-only lookalikes remain unclassified. Registry expansion requires review and provenance before adding rules.

## 7. User workflows

### Local assessment

1. Developer runs the scanner against a Rust workspace.
2. Scanner reports supported evidence types and coverage limitations.
3. Developer exports JSON/CBOM-compatible data and optional SARIF.
4. Developer reviews findings and archives the reproducible report.

### Continuous assessment

1. Repository workflow runs on pull request or default-branch push.
2. Action produces a report and summary.
3. Optional policy gate evaluates only explicitly configured rules.
4. Workflow uploads the report artifact.
5. Later cloud ingestion can retain scan history only with an explicit organization data policy.

### Change review

1. A new scan is compared with the prior report.
2. Added, removed, changed and unresolved findings are identified.
3. Each change links to evidence and rule provenance.
4. A human reviews and records disposition; no automatic cryptographic rewrite occurs.

## 8. Risk intelligence principles

Do not introduce a composite risk score until the inputs and calibration method are documented. The first release should show transparent dimensions separately:

- Evidence strength/type.
- Algorithm lifecycle or standards status, with source and review date.
- Data sensitivity and confidentiality lifetime, only when supplied by the customer.
- External exposure and business criticality, only when supported by customer context.
- Migration complexity, initially qualitative and explicitly provisional.

A later score must publish its formula, weighting, missing-data treatment, version, rationale and validation results. No hidden score or untraceable recommendation.

## 9. Commercial validation

The proposed Community, Developer Pro, Team, Enterprise and Enterprise Plus prices in the master brief are hypotheses, not validated prices.

Before implementing billing:
- Interview security and platform teams across financial services, telecom and enterprise software.
- Test whether inventory visibility is urgent and budgeted independently of broad PQC transformation.
- Run 3–5 design-partner pilots.
- Measure time to first useful finding, repository coverage, precision/false-positive rate, repeat usage and willingness to pay.
- Validate deployment preferences and data-residency requirements.

## 10. MVP success criteria

- Existing Marketplace Action consumers remain compatible.
- Malicious repository metadata cannot inject Markdown/job-summary content or escape the selected scan root.
- Input sizes and workspace discovery are bounded.
- Manifest-only findings are never represented as resolved dependency graph entries.
- Lockfile-derived findings preserve package/version and dependency edge evidence.
- Report output is deterministic for identical inputs/configuration, excluding explicitly variable scan timestamps.
- A labelled fixture corpus supports precision/false-positive measurement.
- Every finding states what it establishes and what it does not.
- No production dashboard uses fabricated findings.
- Customer pilots validate the workflow before enterprise SaaS breadth is built.


## 11. Initial Rust evidence model implementation

The core crate now contains an initial dependency-free Rust model in `crates/aegis-pq-core/src/inventory.rs`:

- Explicit evidence types: manifest declaration, lockfile package, source API reference, runtime observation and independently verified.
- Explicit dependency scopes: direct, transitive, development, build, target-specific and unknown.
- A classification-rule structure with rule ID, registry version, canonical package, classification and source reference.
- An inventory finding structure with evidence type, scope, package/version and repository-relative evidence path.
- Deterministic transparent finding IDs using unambiguous UTF-8 hex components; this is an identifier, not a cryptographic digest.
- Validation rejects empty provenance fields and absolute or parent-traversing evidence paths.

The core crate now also contains an initial read-only Cargo text parser in `crates/aegis-pq-core/src/cargo.rs`:
- Parses Cargo.lock package name/version records as lockfile-package evidence.
- Parses normal, development, build and target-specific dependency declarations from Cargo.toml as manifest-declaration evidence.
- Preserves dependency aliases by recording the declared package name.
- Applies a 64 MiB text-input bound and rejects non-repository-relative evidence paths.
- Does not invoke Cargo, build scripts, proc macros or repository code.

The parser is deliberately conservative: Cargo.lock graph edges provide direct/transitive reachability from identified workspace roots, but do not reveal dev/build/target dependency kinds. Workspace discovery is implemented in `crates/aegis-pq-core/src/workspace.rs`. A bounded lexical Rust source scanner in `crates/aegis-pq-core/src/source.rs` detects recognized crate-root paths outside comments and strings and records file/line evidence; it does not resolve aliases, macros, types, or runtime reachability. The local CLI combines these findings with manifest/lockfile evidence and emits the version-1 deterministic JSON envelope with transparent finding IDs. The existing Marketplace Action remains unchanged.
