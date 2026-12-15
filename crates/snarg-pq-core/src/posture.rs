//! Normalized cryptographic posture assets derived from explicit evidence.
//!
//! This first posture contract models dependency assets only. It does not infer
//! algorithms, protocols, certificates, runtime use, risk, compliance, or safety.

use crate::inventory::{EvidenceType, InventoryFinding};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssetKind {
    Dependency,
    Algorithm,
    Protocol,
    Certificate,
}

impl AssetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dependency => "dependency",
            Self::Algorithm => "algorithm",
            Self::Protocol => "protocol",
            Self::Certificate => "certificate",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LifecycleStatus {
    Current,
    Deprecated,
    Disallowed,
    Draft,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceReference {
    pub evidence_type: EvidenceType,
    pub path: String,
    pub line_start: Option<u32>,
    pub line_end: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptographicAsset {
    pub asset_id: String,
    pub kind: AssetKind,
    pub canonical_id: String,
    pub version: Option<String>,
    pub lifecycle_status: LifecycleStatus,
    pub evidence: Vec<EvidenceReference>,
}

impl CryptographicAsset {
    /// Preserve the original evidence claim: a package finding creates only a dependency asset.
    pub fn from_inventory_finding(
        finding: &InventoryFinding,
    ) -> Result<Self, PostureValidationError> {
        finding.validate().map_err(|_| PostureValidationError {
            field: "inventory_finding",
        })?;
        let mut asset = Self {
            asset_id: String::new(),
            kind: AssetKind::Dependency,
            canonical_id: finding.package.clone(),
            version: finding.version.clone(),
            lifecycle_status: LifecycleStatus::Unknown,
            evidence: vec![EvidenceReference {
                evidence_type: finding.evidence_type,
                path: finding.evidence_path.clone(),
                line_start: None,
                line_end: None,
            }],
        };
        asset.asset_id = asset.stable_id();
        asset.validate()?;
        Ok(asset)
    }

    /// Stable, transparent ID; package and path are UTF-8 hex encoded to avoid delimiter ambiguity.
    pub fn stable_id(&self) -> String {
        format!(
            "snarg:asset:v1:{}:{}:{}",
            self.kind.as_str(),
            hex(self.canonical_id.as_bytes()),
            hex(self
                .evidence
                .first()
                .map(|evidence| evidence.path.as_bytes())
                .unwrap_or_default())
        )
    }

    pub fn validate(&self) -> Result<(), PostureValidationError> {
        if self.canonical_id.trim().is_empty() {
            return Err(PostureValidationError {
                field: "canonical_id",
            });
        }
        if self.evidence.is_empty() {
            return Err(PostureValidationError { field: "evidence" });
        }

        // Validate all evidence before checking the derived ID so malformed paths
        // are reported as path errors rather than obscured as an ID mismatch.
        for evidence in &self.evidence {
            validate_path(&evidence.path)?;
            match (evidence.line_start, evidence.line_end) {
                (Some(start), Some(end)) if start > 0 && end >= start => {}
                (None, None) => {}
                _ => {
                    return Err(PostureValidationError {
                        field: "evidence_line_range",
                    });
                }
            }
        }

        if self.asset_id != self.stable_id() {
            return Err(PostureValidationError { field: "asset_id" });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureReport {
    pub schema_version: u32,
    pub registry_version: String,
    pub assets: Vec<CryptographicAsset>,
}

impl PostureReport {
    pub const SCHEMA_VERSION: u32 = 1;

    pub fn new(
        registry_version: impl Into<String>,
        mut assets: Vec<CryptographicAsset>,
    ) -> Result<Self, PostureValidationError> {
        let registry_version = registry_version.into();
        if registry_version.trim().is_empty() {
            return Err(PostureValidationError {
                field: "registry_version",
            });
        }
        for asset in &assets {
            asset.validate()?;
        }
        assets.sort_by(|a, b| a.asset_id.cmp(&b.asset_id));
        if assets
            .windows(2)
            .any(|pair| pair[0].asset_id == pair[1].asset_id)
        {
            return Err(PostureValidationError {
                field: "duplicate_asset_id",
            });
        }
        Ok(Self {
            schema_version: Self::SCHEMA_VERSION,
            registry_version,
            assets,
        })
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

fn validate_path(path: &str) -> Result<(), PostureValidationError> {
    let invalid = path.trim().is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || path.as_bytes().get(1) == Some(&b':');
    if invalid {
        return Err(PostureValidationError {
            field: "evidence_path",
        });
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 15) as usize] as char);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostureValidationError {
    pub field: &'static str,
}

impl fmt::Display for PostureValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid posture field: {}", self.field)
    }
}

impl std::error::Error for PostureValidationError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{ClassificationRule, DependencyScope};

    fn finding(path: &str) -> InventoryFinding {
        InventoryFinding {
            rule: ClassificationRule {
                rule_id: "PQC-ML-KEM".into(),
                registry_version: "2026.12.0".into(),
                canonical_package: "ml-kem".into(),
                classification: "post-quantum-kem".into(),
                source_reference: "https://crates.io/crates/ml-kem".into(),
            },
            evidence_type: EvidenceType::LockfilePackage,
            dependency_scope: DependencyScope::Transitive,
            package: "ml-kem".into(),
            version: Some("0.3.4".into()),
            evidence_path: path.into(),
        }
    }

    #[test]
    fn package_evidence_creates_dependency_asset_without_runtime_claim() {
        let asset = CryptographicAsset::from_inventory_finding(&finding("Cargo.lock")).unwrap();
        assert_eq!(asset.kind, AssetKind::Dependency);
        assert_eq!(asset.lifecycle_status, LifecycleStatus::Unknown);
        assert_eq!(
            asset.evidence[0].evidence_type,
            EvidenceType::LockfilePackage
        );
        assert_eq!(asset.asset_id, asset.stable_id());
    }

    #[test]
    fn asset_id_is_stable_and_path_sensitive() {
        let a = CryptographicAsset::from_inventory_finding(&finding("Cargo.lock")).unwrap();
        let b = CryptographicAsset::from_inventory_finding(&finding("Cargo.lock")).unwrap();
        let c = CryptographicAsset::from_inventory_finding(&finding("vendor/Cargo.lock")).unwrap();
        assert_eq!(a.asset_id, b.asset_id);
        assert_ne!(a.asset_id, c.asset_id);
    }

    #[test]
    fn rejects_tampered_ids_and_unsafe_paths() {
        let mut asset = CryptographicAsset::from_inventory_finding(&finding("Cargo.lock")).unwrap();
        asset.asset_id.push_str("tampered");
        assert_eq!(asset.validate().unwrap_err().field, "asset_id");
        asset.asset_id = asset.stable_id();
        asset.evidence[0].path = "../outside/Cargo.lock".into();
        assert_eq!(asset.validate().unwrap_err().field, "evidence_path");
    }

    #[test]
    fn rejects_non_normalized_and_windows_paths() {
        for path in [
            ".",
            "src/./lib.rs",
            "C:/repo/Cargo.lock",
            "src\\lib.rs",
            "src//lib.rs",
        ] {
            let mut asset =
                CryptographicAsset::from_inventory_finding(&finding("Cargo.lock")).unwrap();
            asset.evidence[0].path = path.into();
            assert_eq!(
                asset.validate().unwrap_err().field,
                "evidence_path",
                "{path}"
            );
        }
    }

    #[test]
    fn line_ranges_must_be_complete_and_ordered() {
        let mut asset = CryptographicAsset::from_inventory_finding(&finding("src/lib.rs")).unwrap();
        asset.evidence[0].line_start = Some(9);
        assert_eq!(asset.validate().unwrap_err().field, "evidence_line_range");
        asset.evidence[0].line_end = Some(12);
        assert!(asset.validate().is_ok());
    }

    #[test]
    fn report_is_versioned_and_deterministically_sorted() {
        let a = CryptographicAsset::from_inventory_finding(&finding("z/Cargo.lock")).unwrap();
        let b = CryptographicAsset::from_inventory_finding(&finding("a/Cargo.lock")).unwrap();
        let report = PostureReport::new("2026.12.0", vec![a, b]).unwrap();
        assert_eq!(report.schema_version, 1);
        assert!(report.assets[0].asset_id < report.assets[1].asset_id);
        assert!(report.to_json().unwrap().contains("\"schema_version\": 1"));
    }

    #[test]
    fn rejects_duplicate_asset_ids() {
        let asset = CryptographicAsset::from_inventory_finding(&finding("Cargo.lock")).unwrap();
        assert_eq!(
            PostureReport::new("2026.12.0", vec![asset.clone(), asset])
                .unwrap_err()
                .field,
            "duplicate_asset_id"
        );
    }

    #[test]
    fn rejects_empty_registry_version() {
        assert_eq!(
            PostureReport::new(" ", vec![]).unwrap_err().field,
            "registry_version"
        );
    }
}
