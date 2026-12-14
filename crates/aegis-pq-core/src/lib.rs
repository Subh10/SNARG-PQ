//! AEGIS-PQ Core: stable, developer-facing foundations.
pub mod inventory;
/// Canonical cryptographic assets, provenance, and explicit relationships.
pub mod crypto_asset;
pub mod cargo;
pub mod classification_registry;
pub const VERSION:&str=env!("CARGO_PKG_VERSION");
pub const IMPLEMENTATION_STATUS:&str="inventory-first; opt-in cryptographic integration under evaluation";
#[cfg(feature="ml-kem-api")] pub mod ml_kem;
#[cfg(feature="ml-kem-eval")] pub mod ml_kem_eval;
pub mod workspace;
pub mod source;
#[cfg(feature="ml-kem-kdf")] pub mod ml_kem_kdf;
#[cfg(feature="ml-kem-aead")] pub mod ml_kem_aead;
#[cfg(feature="ml-kem-aead")] mod aead_backend_probe;
