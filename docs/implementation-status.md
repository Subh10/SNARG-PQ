# SNARG-PQ implementation status

> This register describes the shipped `main` baseline only. Features present solely on the cumulative integration branch or in unmerged pull requests are tracked separately in [integration-status.md](integration-status.md) and must not be represented as released capabilities.

**Last reviewed:** 2026-12-18  
**Authority:** `docs/implementation-status.json` is the machine-readable source of truth.

## Status definitions
- **Implemented:** code exists in the canonical repository and is integrated into the documented workflow.
- **Early preview:** limited usable functionality exists, but coverage and compatibility are not mature.
- **Under development:** implementation exists but scope or validation is incomplete.
- **Partially implemented:** only a subset of the promised evidence or workflow is present.
- **Implemented experimentally:** opt-in evaluation code/tests exist; not approved for production use.
- **Foundation only:** primitives or early groundwork exist, not a complete user-facing capability.
- **Not implemented:** no deliverable implementation is available.
- **Roadmap:** intended future capability; no production implementation is claimed.

## Capability register

| Capability | Status | Evidence / limits |
|---|---|---|
| Rust dependency inventory | Implemented | GitHub Action reads Cargo.lock or Cargo.toml and emits inventory reports. Package-name registry is deliberately limited. |
| GitHub Actions integration | Implemented | Composite Action and CI workflows. |
| Local Discover CLI | Early preview | Read-only Cargo inventory and bounded workspace discovery. |
| Cryptographic asset graph | Under development | Dependency graph and typed relationships are evolving; not a complete enterprise asset graph. |
| Evidence provenance | Partially implemented | Registry rule IDs/source references and source file/line evidence for supported matches. |
| Rust source-level discovery | Early lexical scanner | Recognized crate-root syntax; no complete parser, type resolution, data-flow or runtime proof. |
| ML-KEM-768 | Implemented experimentally | Feature-gated evaluation, pinned test vectors and interoperability tests; no production API/certification. |
| ML-DSA integration | Not implemented | No algorithm integration. |
| SLH-DSA integration | Not implemented | No algorithm integration. |
| CBOM generation | Not implemented | No schema-validated CBOM exporter. |
| SARIF export | Not implemented | No SARIF exporter. |
| AI-powered security analysis | Roadmap | No production AI analysis engine. |
| Enterprise governance | Foundation only | Early authorization/policy/identity/audit primitives; not complete governance workflows. |
| SaaS dashboard/API | Not implemented | No supported hosted dashboard or product API. |
| Multi-tenant architecture | Not implemented | No supported multi-tenant SaaS architecture. |

## Reporting rules
1. Never promote an experimental or early-preview capability to "implemented" without code and validation evidence.
2. Never infer runtime cryptographic use from a dependency or lexical source match.
3. Do not describe the current JSON envelope as CBOM or SARIF.
4. Do not imply ML-DSA or SLH-DSA are implemented because the registry recognizes their package names.
5. Keep hosted SaaS and multi-tenancy marked not implemented until tenant isolation, authentication, authorization, retention, encryption, audit, operations and security review gates are complete.
6. Keep unmerged pull requests and development branches distinct from capabilities shipped on the default branch.
