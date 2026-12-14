# Cryptographic asset graph — PR #137 foundation

## Purpose
Normalize scanner observations into cryptographic assets, provenance records, and explicit relationships. This is a foundation for later posture analysis, not a risk engine, compliance assessment, runtime sensor, or quantum-safety verdict.

## Model
- Asset identity is a stable transparent identifier over kind, normalized name, version, classification, and parameter set. It is not a cryptographic digest.
- Asset kinds include package, algorithm, protocol, certificate, key metadata, and provider. Secret values and key material are out of scope.
- Evidence records preserve source kind/reference, optional locator and observation time, collector identity/version, and limitations. Unknown observation time remains absent.
- Relationships are typed directed edges: depends-on, implements, uses, protects, issued-by, and hosted-by. Endpoints and evidence references must resolve inside the inventory.
- Validation checks schema version, canonical IDs, uniqueness, known references, no self-edges, and a 16 MiB import bound.

## Ingestion and compatibility
The first adapter imports existing Discover schema-v1 reports without changing their wire format or Marketplace Action outputs. It preserves evidence types and source paths. It does not infer dependency edges from a flat findings list. Canonical AEGIS JSON is independently versioned and deterministically sorted.

## CycloneDX / CBOM boundary
The initial export is a CycloneDX 1.6 base-envelope projection with namespaced aegis properties and dependency edges. It is deliberately a projection, not a certified CBOM export: this change does not assert that every cryptographic property maps to the current CycloneDX CBOM schema. Before claiming CBOM conformance, pin the official schema, validate fixtures, and map the relevant cryptoProperties structures with round-trip tests. The projection preserves asset IDs and evidence references for a later conformant adapter.

## Security and limitations
No private keys, secret keys, credentials, or raw key material are accepted. Collectors must enforce path, endpoint, and tenant boundaries. Edges are recorded only when supplied by evidence-producing adapters; no relationship is guessed from co-occurrence. Multi-tenant persistence requires separate authorization, retention, and audit controls.

Not included: cloud inventory connectors, PKI/KMS/HSM calls, network probing, runtime telemetry, AI interpretation, automated remediation, risk scoring, or production persistence.
