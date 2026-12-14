//! Deterministic, explainable correlation of AppSec observations and posture assets.
//!
//! Review priority is a triage aid, not a vulnerability severity, exploitability,
//! likelihood, compliance, or risk probability. Every factor is returned explicitly.

use crate::appsec::{AppSecFinding, AppSecObservationKind};
use crate::inventory::{DependencyScope, EvidenceType};
use crate::posture::CryptographicAsset;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReviewPriority {
    Routine,
    Elevated,
    Expedited,
}

/// One transparent contribution to a deterministic review-priority score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorityFactor {
    pub name: String,
    pub points: u8,
    pub rationale: String,
}

/// A finding correlated to an asset only by exact package identity and evidence path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatedSecurityObservation {
    pub finding_id: String,
    pub asset_id: String,
    pub package: String,
    pub evidence_path: String,
    pub review_priority: ReviewPriority,
    pub review_priority_score: u8,
    pub factors: Vec<PriorityFactor>,
    pub limitations: Vec<String>,
}

/// Correlate observations with posture assets without guessing package aliases or algorithms.
pub fn correlate(
    findings: &[AppSecFinding],
    assets: &[CryptographicAsset],
) -> Result<Vec<CorrelatedSecurityObservation>, IntelligenceError> {
    for finding in findings {
        finding
            .validate()
            .map_err(|_| IntelligenceError { field: "finding" })?;
    }
    for asset in assets {
        asset
            .validate()
            .map_err(|_| IntelligenceError { field: "asset" })?;
    }

    let mut output = Vec::new();
    for finding in findings {
        let matches: Vec<_> = assets
            .iter()
            .filter(|asset| {
                asset.canonical_id == finding.package
                    && asset
                        .evidence
                        .iter()
                        .any(|evidence| evidence.path == finding.evidence_path)
            })
            .collect();
        if matches.len() > 1 {
            return Err(IntelligenceError {
                field: "ambiguous_asset_correlation",
            });
        }
        if let Some(asset) = matches.first() {
            output.push(build_observation(finding, asset));
        }
    }
    output.sort_by(|a, b| a.finding_id.cmp(&b.finding_id));
    if output
        .windows(2)
        .any(|pair| pair[0].finding_id == pair[1].finding_id)
    {
        return Err(IntelligenceError {
            field: "duplicate_finding_id",
        });
    }
    Ok(output)
}

fn build_observation(
    finding: &AppSecFinding,
    asset: &CryptographicAsset,
) -> CorrelatedSecurityObservation {
    let mut factors = Vec::new();
    let category_points = match finding.observation_kind {
        AppSecObservationKind::ClassicalPublicKeyDependencyObserved => 40,
        AppSecObservationKind::PostQuantumDependencyObserved => 30,
        AppSecObservationKind::UnclassifiedDependencyObserved => 20,
        AppSecObservationKind::OtherClassifiedDependencyObserved => 10,
    };
    factors.push(PriorityFactor {
        name: "inventory-category".into(),
        points: category_points,
        rationale: format!(
            "Observation category: {}",
            finding.observation_kind.as_str()
        ),
    });

    let scope_points = match finding.dependency_scope {
        DependencyScope::Direct => 20,
        DependencyScope::Transitive => 10,
        DependencyScope::TargetSpecific => 5,
        DependencyScope::Development | DependencyScope::Build | DependencyScope::Unknown => 0,
    };
    factors.push(PriorityFactor {
        name: "dependency-scope".into(),
        points: scope_points,
        rationale: format!(
            "Observed dependency scope: {}",
            finding.dependency_scope.as_str()
        ),
    });

    let evidence_points = match finding.evidence_type {
        EvidenceType::RuntimeObservation | EvidenceType::SourceApiReference => 20,
        EvidenceType::ManifestDeclaration => 10,
        EvidenceType::LockfilePackage => 5,
        EvidenceType::IndependentlyVerified => 20,
    };
    factors.push(PriorityFactor {
        name: "evidence-kind".into(),
        points: evidence_points,
        rationale: format!("Evidence kind: {}", finding.evidence_type.as_str()),
    });

    let score = category_points + scope_points + evidence_points;
    let review_priority = if score >= 65 {
        ReviewPriority::Expedited
    } else if score >= 40 {
        ReviewPriority::Elevated
    } else {
        ReviewPriority::Routine
    };
    CorrelatedSecurityObservation {
        finding_id: finding.finding_id.clone(),
        asset_id: asset.asset_id.clone(),
        package: finding.package.clone(),
        evidence_path: finding.evidence_path.clone(),
        review_priority,
        review_priority_score: score,
        factors,
        limitations: vec![
            "Review priority is a deterministic triage heuristic, not vulnerability severity or exploitability.".into(),
            "Correlation requires exact package identity and matching repository evidence path.".into(),
            "Dependency evidence does not establish runtime use, reachability, or algorithm selection.".into(),
            "No model-generated conclusion or autonomous remediation is performed.".into(),
        ],
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntelligenceError {
    pub field: &'static str,
}

impl fmt::Display for IntelligenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid security intelligence input: {}", self.field)
    }
}

impl std::error::Error for IntelligenceError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appsec::AppSecFinding;
    use crate::inventory::{ClassificationRule, DependencyScope, EvidenceType, InventoryFinding};
    use crate::posture::CryptographicAsset;

    fn inventory(scope: DependencyScope, evidence_type: EvidenceType) -> InventoryFinding {
        InventoryFinding {
            rule: ClassificationRule {
                rule_id: "RUST-CLASSICAL".into(),
                registry_version: "2026.12.0".into(),
                canonical_package: "rsa".into(),
                classification: "classical-public-key".into(),
                source_reference: "https://example.invalid/rule".into(),
            },
            evidence_type,
            dependency_scope: scope,
            package: "rsa".into(),
            version: Some("0.9.0".into()),
            evidence_path: "Cargo.lock".into(),
        }
    }

    fn inputs(scope: DependencyScope, kind: EvidenceType) -> (AppSecFinding, CryptographicAsset) {
        let source = inventory(scope, kind);
        (
            AppSecFinding::from_inventory(&source).unwrap(),
            CryptographicAsset::from_inventory_finding(&source).unwrap(),
        )
    }

    #[test]
    fn exact_package_and_evidence_path_are_required_for_correlation() {
        let (finding, asset) = inputs(DependencyScope::Direct, EvidenceType::ManifestDeclaration);
        assert_eq!(
            correlate(std::slice::from_ref(&finding), std::slice::from_ref(&asset))
                .unwrap()
                .len(),
            1
        );
        let mut wrong_path = asset.clone();
        wrong_path.evidence[0].path = "other/Cargo.lock".into();
        wrong_path.asset_id = wrong_path.stable_id();
        assert!(correlate(&[finding], &[wrong_path]).unwrap().is_empty());
    }

    #[test]
    fn returns_transparent_factors_and_bounded_priority() {
        let (finding, asset) = inputs(DependencyScope::Direct, EvidenceType::RuntimeObservation);
        let result = correlate(&[finding], &[asset]).unwrap();
        assert_eq!(result[0].review_priority_score, 80);
        assert_eq!(result[0].review_priority, ReviewPriority::Expedited);
        assert_eq!(
            result[0]
                .factors
                .iter()
                .map(|factor| factor.points)
                .sum::<u8>(),
            80
        );
        assert_eq!(result[0].factors.len(), 3);
        assert!(
            result[0]
                .limitations
                .iter()
                .any(|text| text.contains("not vulnerability severity"))
        );
    }

    #[test]
    fn package_names_are_not_fuzzy_matched() {
        let (finding, mut asset) =
            inputs(DependencyScope::Direct, EvidenceType::ManifestDeclaration);
        asset.canonical_id = "rsa-alias".into();
        asset.asset_id = asset.stable_id();
        assert!(correlate(&[finding], &[asset]).unwrap().is_empty());
    }

    #[test]
    fn rejects_ambiguous_matching_assets() {
        let (finding, asset) = inputs(DependencyScope::Transitive, EvidenceType::LockfilePackage);
        assert_eq!(
            correlate(&[finding], &[asset.clone(), asset])
                .unwrap_err()
                .field,
            "ambiguous_asset_correlation"
        );
    }

    #[test]
    fn scope_and_evidence_change_only_explainable_score_components() {
        let (direct, direct_asset) =
            inputs(DependencyScope::Direct, EvidenceType::ManifestDeclaration);
        let (dev, dev_asset) = inputs(DependencyScope::Development, EvidenceType::LockfilePackage);
        let direct_score = correlate(&[direct], &[direct_asset]).unwrap()[0].review_priority_score;
        let dev_score = correlate(&[dev], &[dev_asset]).unwrap()[0].review_priority_score;
        assert_eq!(direct_score, 70);
        assert_eq!(dev_score, 45);
        assert!(direct_score > dev_score);
    }
}
