//! Evidence-gated linkage between explicit algorithm identifiers and the standards catalogue.
//!
//! Package names and dependency records cannot identify a concrete algorithm or
//! parameter set. Callers must supply an exact canonical identifier observed in
//! source evidence. This records an observation, not runtime execution or validation.
use crate::crypto_registry::{self, AlgorithmFamily};
use std::fmt;

/// Describes specificity of the supplied evidence, not probability or assurance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceConfidence {
    ExplicitCanonicalIdentifier,
}

/// Exact canonical identifier and repository location where it was observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmEvidenceObservation {
    pub canonical_algorithm_id: String,
    pub evidence_path: String,
    pub line_start: Option<u32>,
    pub line_end: Option<u32>,
}

/// Standards catalogue metadata linked to one explicit source observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAlgorithmEvidence {
    pub canonical_algorithm_id: String,
    pub family: AlgorithmFamily,
    pub standard_id: String,
    pub standard_title: String,
    pub standard_lifecycle: String,
    pub publication_date: String,
    pub standard_source_url: String,
    pub evidence_path: String,
    pub line_start: Option<u32>,
    pub line_end: Option<u32>,
    pub confidence: EvidenceConfidence,
}

/// Resolve exact canonical identifiers only; no package or family inference is performed.
pub fn resolve_explicit_identifier(
    observation: &AlgorithmEvidenceObservation,
) -> Result<ResolvedAlgorithmEvidence, AlgorithmEvidenceError> {
    validate_observation(observation)?;
    let entry = crypto_registry::get(&observation.canonical_algorithm_id).ok_or(
        AlgorithmEvidenceError {
            field: "unknown_canonical_algorithm_id",
        },
    )?;
    Ok(ResolvedAlgorithmEvidence {
        canonical_algorithm_id: entry.canonical_id.to_owned(),
        family: entry.family,
        standard_id: entry.standard_id.to_owned(),
        standard_title: entry.standard_title.to_owned(),
        standard_lifecycle: match entry.lifecycle {
            crypto_registry::StandardLifecycle::Final => "final",
        }
        .to_owned(),
        publication_date: entry.publication_date.to_owned(),
        standard_source_url: entry.source_url.to_owned(),
        evidence_path: observation.evidence_path.clone(),
        line_start: observation.line_start,
        line_end: observation.line_end,
        confidence: EvidenceConfidence::ExplicitCanonicalIdentifier,
    })
}

fn validate_observation(o: &AlgorithmEvidenceObservation) -> Result<(), AlgorithmEvidenceError> {
    if o.canonical_algorithm_id.trim().is_empty() {
        return Err(AlgorithmEvidenceError {
            field: "canonical_algorithm_id",
        });
    }
    let p = o.evidence_path.as_str();
    if p.trim().is_empty()
        || p.starts_with('/')
        || p.contains('\\')
        || p.split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || p.as_bytes().get(1) == Some(&b':')
    {
        return Err(AlgorithmEvidenceError {
            field: "evidence_path",
        });
    }
    match (o.line_start, o.line_end) {
        (Some(start), Some(end)) if start > 0 && end >= start => {}
        (None, None) => {}
        _ => {
            return Err(AlgorithmEvidenceError {
                field: "evidence_line_range",
            });
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmEvidenceError {
    pub field: &'static str,
}
impl fmt::Display for AlgorithmEvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid algorithm evidence field: {}", self.field)
    }
}
impl std::error::Error for AlgorithmEvidenceError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(id: &str) -> AlgorithmEvidenceObservation {
        AlgorithmEvidenceObservation {
            canonical_algorithm_id: id.into(),
            evidence_path: "src/crypto.rs".into(),
            line_start: Some(12),
            line_end: Some(12),
        }
    }

    #[test]
    fn exact_identifier_resolves_with_normative_provenance_and_evidence() {
        let r = resolve_explicit_identifier(&observation("ML-KEM-768")).unwrap();
        assert_eq!(r.canonical_algorithm_id, "ML-KEM-768");
        assert_eq!(r.family, AlgorithmFamily::KeyEncapsulation);
        assert_eq!(r.standard_id, "FIPS 203");
        assert_eq!(r.standard_lifecycle, "final");
        assert_eq!(r.evidence_path, "src/crypto.rs");
        assert_eq!(r.line_start, Some(12));
        assert_eq!(
            r.confidence,
            EvidenceConfidence::ExplicitCanonicalIdentifier
        );
        assert!(r.standard_source_url.starts_with("https://csrc.nist.gov/"));
    }

    #[test]
    fn every_registry_entry_can_be_resolved_exactly() {
        for entry in crypto_registry::entries() {
            let r = resolve_explicit_identifier(&observation(entry.canonical_id)).unwrap();
            assert_eq!(r.canonical_algorithm_id, entry.canonical_id);
            assert_eq!(r.standard_id, entry.standard_id);
        }
    }

    #[test]
    fn package_names_families_and_unknown_ids_are_not_inferred() {
        for id in [
            "ml-kem",
            "ml-kem-768",
            "ML-KEM",
            "pqcrypto-mlkem",
            "UNKNOWN",
        ] {
            assert_eq!(
                resolve_explicit_identifier(&observation(id))
                    .unwrap_err()
                    .field,
                "unknown_canonical_algorithm_id"
            );
        }
    }

    #[test]
    fn rejects_unsafe_paths_and_invalid_line_ranges() {
        let mut o = observation("ML-KEM-768");
        o.evidence_path = "../outside.rs".into();
        assert_eq!(
            resolve_explicit_identifier(&o).unwrap_err().field,
            "evidence_path"
        );
        let mut o = observation("ML-KEM-768");
        o.line_end = None;
        assert_eq!(
            resolve_explicit_identifier(&o).unwrap_err().field,
            "evidence_line_range"
        );
    }

    #[test]
    fn catalogue_status_is_not_implementation_assurance() {
        let r = resolve_explicit_identifier(&observation("ML-DSA-65")).unwrap();
        assert_eq!(r.standard_lifecycle, "final");
        // No runtime-use, FIPS-validation, implementation-correctness, or safety claim exists.
    }
}
