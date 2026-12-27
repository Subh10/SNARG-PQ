//! SNARG-PQ Core: stable, developer-facing foundations.
//!
//! Cryptographic functionality is feature-gated and remains under evaluation.
//! Do not treat this scaffold as a production-approved cryptographic service.

/// Evidence-oriented inventory model shared by discovery tools.
pub mod inventory;

/// Normalized, evidence-linked cryptographic posture assets.
pub mod posture;

/// Versioned, provenance-backed post-quantum algorithm standards registry.
pub mod crypto_registry;

/// Evidence-gated linkage from explicit algorithm identifiers to standards metadata.
pub mod crypto_evidence;

/// Deterministic, evidence-backed application-security observations.
pub mod appsec;

/// Explainable correlation and review prioritization for security observations.
pub mod security_intelligence;

/// Guardrails for optional AI-assisted security review drafts.
pub mod ai_review;

/// Offline benchmark for deterministic validation of AI security-review drafts.
pub mod ai_review_benchmark;

/// Versioned, human-reviewed quality scoring for AI security-review evaluations.
pub mod ai_review_quality;

/// Versioned, dry-run-only AI security playbook planning.
pub mod ai_playbook;

/// Approval-gated, dry-run security orchestration workflow contracts.
pub mod security_orchestration;

/// Human decision lifecycle for approval-gated orchestration plans.
pub mod approval_lifecycle;

/// Bounded, ordered in-memory audit history for orchestration events.
pub mod orchestration_audit_log;

/// Approval-bound, single-step connector authorization receipts.
pub mod connector_authorization;

/// Tenant-scoped, approval-bound metadata-only connector dispatch intents.
pub mod connector_dispatch;

/// Typed payload resolution and connector adapter contracts; no I/O is performed.
pub mod connector_adapter;

/// Explicitly opted-in, bounded provider transport boundary for AI review.
pub mod ai_provider;

/// Privacy-minimized usage, latency, token, and estimated-cost telemetry for AI providers.
pub mod ai_provider_telemetry;

/// Zeroizing credential container and application-owned secret-source contract.
/// Enable with the ai-provider-secrets feature.
#[cfg(feature = "ai-provider-secrets")]
pub mod ai_provider_secrets;

// HTTPS-only provider adapter boundary; requires explicit secret handling.
#[cfg(feature = "ai-provider-secrets")]
pub mod ai_provider_https;

/// Opt-in OpenRouter Chat Completions adapter; uses application-owned HTTPS transport.
#[cfg(feature = "ai-provider-secrets")]
pub mod ai_provider_openrouter;

/// Read-only Cargo manifest and lockfile parsing.
pub mod cargo;

/// Explicit, provenance-backed Cargo package classification rules.
pub mod classification_registry;

/// Current scaffold version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Describes the implementation status of the core crate.
pub const IMPLEMENTATION_STATUS: &str =
    "inventory-first; opt-in cryptographic integration under evaluation";

/// Feature-gated ML-KEM-768 API backed by RustCrypto.
///
/// Enable with the ml-kem-api Cargo feature. This remains under evaluation
/// and must not be treated as a production-approved cryptographic service.
#[cfg(feature = "ml-kem-api")]
pub mod ml_kem;

/// Isolated ML-KEM-768 evaluation support.
#[cfg(feature = "ml-kem-eval")]
pub mod ml_kem_eval;

/// Bounded, read-only Cargo workspace member discovery.
pub mod workspace;

/// Conservative Rust source API-reference scanning.
pub mod source;

/// Feature-gated HKDF-SHA-256 derivation from ML-KEM shared secrets.
#[cfg(feature = "ml-kem-kdf")]
pub mod ml_kem_kdf;

/// Feature-gated AES-256-GCM-SIV authenticated-encryption API.
///
/// This primitive does not provide peer authentication, replay protection,
/// protocol framing, or a complete secure-messaging protocol.
#[cfg(feature = "ml-kem-aead")]
pub mod ml_kem_aead;

/// Private backend compatibility tests for AES-256-GCM-SIV.
#[cfg(feature = "ml-kem-aead")]
mod aead_backend_probe;

/// Cryptographic material for one-time Tenant Assertion v1 challenges.
#[cfg(feature = "tenant-assertion-v1")]
pub mod challenge_v1;

/// Proposed, feature-gated binary tenant assertion v1 encoder and verifier.
#[cfg(feature = "tenant-assertion-v1")]
pub mod tenant_assertion_v1;
