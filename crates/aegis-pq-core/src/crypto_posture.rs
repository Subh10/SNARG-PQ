//! Deterministic, evidence-linked cryptographic posture signals.
//!
//! This first assessment pass reports review signals from explicit inventory
//! classifications. It does not infer runtime use, exploitability, quantum
//! safety, compliance, or an aggregate risk score.
use crate::crypto_asset::{AssetKind, CryptoInventory, CryptoInventoryError};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt};

pub const POSTURE_SCHEMA_VERSION: u32 = 1;
pub const RULE_SET_VERSION: &str = "snarg-crypto-posture-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PostureSignal {
    ClassicalPublicKeyPackageObserved,
    PostQuantumPackageObserved,
    UnclassifiedPackageObserved,
}
impl PostureSignal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClassicalPublicKeyPackageObserved => "classical-public-key-package-observed",
            Self::PostQuantumPackageObserved => "post-quantum-package-observed",
            Self::UnclassifiedPackageObserved => "unclassified-package-observed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReviewPriority {
    Review,
    Informational,
    NeedsContext,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureFinding {
    /// Stable transparent identifier, not a cryptographic digest.
    pub finding_id: String,
    pub asset_id: String,
    pub signal: PostureSignal,
    /// A triage hint, not a severity or quantified risk score.
    pub review_priority: ReviewPriority,
    pub title: String,
    pub rationale: String,
    pub recommended_action: String,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    #[serde(default)]
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureAssessment {
    pub schema_version: u32,
    pub source_inventory_schema_version: u32,
    pub rule_set_version: String,
    pub findings: Vec<PostureFinding>,
}

impl PostureAssessment {
    /// Assess only explicit package classifications present in the inventory.
    /// Unknown classifications are surfaced as needing context, never guessed.
    pub fn assess(inventory: &CryptoInventory) -> Result<Self, PostureError> {
        inventory
            .validate()
            .map_err(PostureError::InvalidInventory)?;
        let evidence_by_id = inventory
            .evidence
            .iter()
            .map(|e| (e.evidence_id.as_str(), e))
            .collect::<std::collections::BTreeMap<_, _>>();
        let mut findings = Vec::new();

        for asset in inventory
            .assets
            .iter()
            .filter(|a| a.kind == AssetKind::Package)
        {
            let (signal, priority, title, rationale, action) = match asset
                .algorithm_class
                .as_deref()
            {
                    Some("classical-public-key") => (
                        PostureSignal::ClassicalPublicKeyPackageObserved,
                        ReviewPriority::Review,
                        "Classical public-key package observed",
                        "The inventory classification identifies a classical public-key package. Package presence alone does not prove that the code is enabled, reachable, or used to protect data.",
                        "Confirm actual algorithm use, protocol context, data lifetime and sensitivity, then record an owner and migration decision.",
                    ),
                    Some("post-quantum-kem")
                    | Some("post-quantum-signature")
                    | Some("post-quantum-cryptography-package") => (
                        PostureSignal::PostQuantumPackageObserved,
                        ReviewPriority::Informational,
                        "Post-quantum package observed",
                        "The inventory classification identifies a package associated with post-quantum cryptography. Package presence does not establish correct configuration, standards conformance, or effective protection.",
                        "Verify the algorithm, parameter set, implementation version, protocol integration and approved deployment configuration.",
                    ),
                    _ => (
                        PostureSignal::UnclassifiedPackageObserved,
                        ReviewPriority::NeedsContext,
                        "Package classification needs context",
                        "The package has no recognized posture classification in this rule-set version. No cryptographic property or risk level is inferred.",
                        "Enrich the inventory with authoritative algorithm, protocol and usage evidence before assigning posture.",
                    ),
                };

            let mut evidence_ids = asset.evidence_ids.clone();
            evidence_ids.sort();
            let mut limitations = BTreeSet::new();
            limitations.insert(
                "Dependency inventory does not establish runtime use, reachability, or enabled configuration.".to_owned(),
            );
            if evidence_ids.is_empty() {
                limitations.insert("No provenance evidence is attached to this asset.".to_owned());
            }
            for id in &evidence_ids {
                if let Some(evidence) = evidence_by_id.get(id.as_str()) {
                    limitations.extend(evidence.limitations.iter().cloned());
                }
            }
            findings.push(PostureFinding {
                finding_id: finding_id(&asset.asset_id, signal),
                asset_id: asset.asset_id.clone(),
                signal,
                review_priority: priority,
                title: title.to_owned(),
                rationale: rationale.to_owned(),
                recommended_action: action.to_owned(),
                evidence_ids,
                limitations: limitations.into_iter().collect(),
            });
        }

        findings.sort_by(|a, b| a.finding_id.cmp(&b.finding_id));
        let assessment = Self {
            schema_version: POSTURE_SCHEMA_VERSION,
            source_inventory_schema_version: inventory.schema_version,
            rule_set_version: RULE_SET_VERSION.to_owned(),
            findings,
        };
        assessment.validate()?;
        Ok(assessment)
    }

    pub fn validate(&self) -> Result<(), PostureError> {
        if self.schema_version != POSTURE_SCHEMA_VERSION {
            return Err(PostureError::InvalidAssessment(
                "unsupported posture schema",
            ));
        }
        if self.rule_set_version.trim().is_empty() {
            return Err(PostureError::InvalidAssessment("empty rule-set version"));
        }
        let mut ids = BTreeSet::new();
        for finding in &self.findings {
            if finding.finding_id.trim().is_empty()
                || finding.asset_id.trim().is_empty()
                || finding.title.trim().is_empty()
                || finding.rationale.trim().is_empty()
                || finding.recommended_action.trim().is_empty()
            {
                return Err(PostureError::InvalidAssessment(
                    "empty required finding field",
                ));
            }
            if finding.finding_id != finding_id(&finding.asset_id, finding.signal) {
                return Err(PostureError::InvalidAssessment("finding identity mismatch"));
            }
            if !ids.insert(finding.finding_id.as_str()) {
                return Err(PostureError::InvalidAssessment(
                    "duplicate finding identity",
                ));
            }
            let mut evidence = BTreeSet::new();
            if finding
                .evidence_ids
                .iter()
                .any(|id| id.trim().is_empty() || !evidence.insert(id.as_str()))
            {
                return Err(PostureError::InvalidAssessment(
                    "invalid evidence references",
                ));
            }
        }
        Ok(())
    }

    /// Deterministic JSON suitable for review artifacts and later persistence.
    pub fn to_json(&self) -> Result<String, PostureError> {
        self.validate()?;
        let mut canonical = self.clone();
        canonical
            .findings
            .sort_by(|a, b| a.finding_id.cmp(&b.finding_id));
        for finding in &mut canonical.findings {
            finding.evidence_ids.sort();
            finding.limitations.sort();
            finding.limitations.dedup();
        }
        serde_json::to_string_pretty(&canonical)
            .map_err(|error| PostureError::Serialization(error.to_string()))
    }
}

fn finding_id(asset_id: &str, signal: PostureSignal) -> String {
    format!(
        "snarg:posture:v1:{}:{}",
        hex(asset_id.as_bytes()),
        signal.as_str()
    )
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(DIGITS[(byte >> 4) as usize] as char);
        encoded.push(DIGITS[(byte & 15) as usize] as char);
    }
    encoded
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostureError {
    InvalidInventory(CryptoInventoryError),
    InvalidAssessment(&'static str),
    Serialization(String),
}
impl fmt::Display for PostureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInventory(error) => write!(f, "invalid source inventory: {error}"),
            Self::InvalidAssessment(message) => write!(f, "invalid posture assessment: {message}"),
            Self::Serialization(message) => write!(f, "posture serialization failed: {message}"),
        }
    }
}
impl std::error::Error for PostureError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_asset::{CryptoAsset, CryptoInventory};

    fn inventory(classification: Option<&str>) -> CryptoInventory {
        let mut inventory = CryptoInventory::default();
        let asset = CryptoAsset {
            asset_id: CryptoAsset::stable_id(
                AssetKind::Package,
                "sample-crypto",
                Some("1.2.3"),
                classification,
                None,
            ),
            kind: AssetKind::Package,
            name: "sample-crypto".into(),
            version: Some("1.2.3".into()),
            algorithm_class: classification.map(str::to_owned),
            parameter_set: None,
            purl: None,
            evidence_ids: vec![],
        };
        inventory.assets.push(asset);
        inventory
    }

    #[test]
    fn classical_package_is_flagged_for_contextual_review_not_declared_vulnerable() {
        let result = PostureAssessment::assess(&inventory(Some("classical-public-key"))).unwrap();
        assert_eq!(result.findings.len(), 1);
        assert_eq!(
            result.findings[0].signal,
            PostureSignal::ClassicalPublicKeyPackageObserved
        );
        assert_eq!(result.findings[0].review_priority, ReviewPriority::Review);
        assert!(result.findings[0].rationale.contains("does not prove"));
    }

    #[test]
    fn pqc_package_is_informational_not_a_safety_certification() {
        let result = PostureAssessment::assess(&inventory(Some("post-quantum-kem"))).unwrap();
        assert_eq!(
            result.findings[0].signal,
            PostureSignal::PostQuantumPackageObserved
        );
        assert_eq!(
            result.findings[0].review_priority,
            ReviewPriority::Informational
        );
        assert!(result.findings[0].rationale.contains("does not establish"));
    }

    #[test]
    fn unknown_classification_requires_context_and_is_not_guessed() {
        let result = PostureAssessment::assess(&inventory(Some("unclassified"))).unwrap();
        assert_eq!(
            result.findings[0].review_priority,
            ReviewPriority::NeedsContext
        );
        assert_eq!(
            result.findings[0].signal,
            PostureSignal::UnclassifiedPackageObserved
        );
    }

    #[test]
    fn missing_evidence_is_explicit() {
        let result = PostureAssessment::assess(&inventory(Some("classical-public-key"))).unwrap();
        assert!(
            result.findings[0]
                .limitations
                .iter()
                .any(|v| v.contains("No provenance evidence"))
        );
        assert!(result.findings[0].evidence_ids.is_empty());
    }

    #[test]
    fn output_is_deterministic() {
        let source = inventory(Some("classical-public-key"));
        let first = PostureAssessment::assess(&source)
            .unwrap()
            .to_json()
            .unwrap();
        let second = PostureAssessment::assess(&source)
            .unwrap()
            .to_json()
            .unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn invalid_inventory_fails_closed() {
        let mut source = inventory(Some("classical-public-key"));
        source.schema_version = 99;
        assert!(matches!(
            PostureAssessment::assess(&source),
            Err(PostureError::InvalidInventory(
                CryptoInventoryError::UnsupportedSchema(99)
            ))
        ));
    }

    #[test]
    fn only_package_assets_are_assessed_in_this_release() {
        let mut source = inventory(Some("classical-public-key"));
        source.assets[0].kind = AssetKind::Algorithm;
        source.assets[0].asset_id = CryptoAsset::stable_id(
            AssetKind::Algorithm,
            "sample-crypto",
            Some("1.2.3"),
            Some("classical-public-key"),
            None,
        );
        let result = PostureAssessment::assess(&source).unwrap();
        assert!(result.findings.is_empty());
    }
}
