//! SNARG-PQ Core: stable, developer-facing foundations.
//!
//! Cryptographic functionality is feature-gated and remains under evaluation.
//! Do not treat this scaffold as a production-approved cryptographic service.

pub mod inventory;
pub mod posture;
pub mod crypto_registry;
pub mod crypto_evidence;
pub mod appsec;
pub mod security_intelligence;
pub mod ai_review;
pub mod ai_review_benchmark;
pub mod ai_review_quality;
pub mod ai_playbook;
pub mod security_orchestration;
pub mod approval_lifecycle;
pub mod orchestration_audit_log;
pub mod connector_authorization;
pub mod connector_dispatch;
pub mod connector_adapter;

/// Validated ticket-draft connector adapter over an application-owned transport.
pub mod ticket_draft_adapter;

pub mod ai_provider;
pub mod ai_provider_telemetry;
#[cfg(feature = "ai-provider-secrets")]
pub mod ai_provider_secrets;
#[cfg(feature = "ai-provider-secrets")]
pub mod ai_provider_https;
#[cfg(feature = "ai-provider-secrets")]
pub mod ai_provider_openrouter;
pub mod cargo;
pub mod classification_registry;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const IMPLEMENTATION_STATUS: &str =
    "inventory-first; opt-in cryptographic integration under evaluation";
#[cfg(feature = "ml-kem-api")]
pub mod ml_kem;
#[cfg(feature = "ml-kem-eval")]
pub mod ml_kem_eval;
pub mod workspace;
pub mod source;
#[cfg(feature = "ml-kem-kdf")]
pub mod ml_kem_kdf;
#[cfg(feature = "ml-kem-aead")]
pub mod ml_kem_aead;
#[cfg(feature = "ml-kem-aead")]
mod aead_backend_probe;
