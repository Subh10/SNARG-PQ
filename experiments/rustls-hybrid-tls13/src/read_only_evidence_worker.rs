//! Fail-closed evidence payload boundary for the read-only local evidence connector.
//!
//! This module deliberately does not open filesystem paths. It validates a
//! connector-relative resource name and transforms already-read bytes supplied
//! by a future descriptor-confined reader. Path validation alone is NOT a
//! filesystem sandbox; the eventual reader must use descriptor-relative,
//! no-follow traversal under an opened allowlisted root.

use sha2::{Digest, Sha256};
use std::path::{Component, Path};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceReadPolicy {
    /// Maximum number of bytes accepted before redaction.
    pub max_input_bytes: usize,
    /// Maximum number of bytes emitted after redaction.
    pub max_output_bytes: usize,
}

impl Default for EvidenceReadPolicy {
    fn default() -> Self {
        Self { max_input_bytes: 256 * 1024, max_output_bytes: 256 * 1024 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizedEvidence {
    /// SHA-256 of the original bytes. Raw evidence is never included in audit.
    pub content_sha256: [u8; 32],
    pub original_bytes: usize,
    pub redacted_bytes: usize,
    pub redaction_count: usize,
    pub sanitized_text: String,
}

/// Accept only normalized, relative resource paths. This is a lexical
/// precondition, not protection against symlinks or filesystem races.
pub fn validate_relative_resource_path(value: &str) -> Result<(), &'static str> {
    if value.is_empty() || value.len() > 512 || value.contains('\0') || value.contains('\\') {
        return Err("resource path is empty, too long, or contains a forbidden character");
    }
    let path = Path::new(value);
    if path.is_absolute() {
        return Err("absolute resource paths are forbidden");
    }
    let mut saw_component = false;
    for component in path.components() {
        match component {
            Component::Normal(part) if !part.is_empty() => saw_component = true,
            _ => return Err("resource path must contain only normal relative components"),
        }
    }
    if !saw_component {
        return Err("resource path must identify a resource");
    }
    Ok(())
}

/// Redact common credential forms and return only a digest plus bounded text.
/// The caller must enforce filesystem confinement and read-time limits before
/// passing bytes here. Invalid UTF-8 is rejected rather than lossily decoded.
pub fn sanitize_evidence(
    bytes: &[u8],
    policy: &EvidenceReadPolicy,
) -> Result<SanitizedEvidence, &'static str> {
    if bytes.len() > policy.max_input_bytes {
        return Err("evidence exceeds configured input byte limit");
    }
    let input = std::str::from_utf8(bytes).map_err(|_| "evidence is not valid UTF-8")?;
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let mut output = String::with_capacity(input.len().min(policy.max_output_bytes));
    let mut redaction_count = 0usize;

    // Process one line at a time so multi-word forms such as
    // "Authorization: Bearer <credential>" are detected as a single value.
    for line in input.split_inclusive('\n') {
        let line_without_newline = line.strip_suffix('\n').unwrap_or(line);
        let lower = line_without_newline.to_ascii_lowercase();
        let markers = [
            "authorization: bearer ",
            "api_key=",
            "apikey=",
            "token=",
            "secret=",
            "password=",
        ];
        let found = markers
            .iter()
            .filter_map(|marker| lower.find(marker).map(|index| (index, marker)))
            .min_by_key(|(index, _)| *index);

        if let Some((index, marker)) = found {
            let value_start = index + marker.len();
            output.push_str(&line_without_newline[..value_start]);
            output.push_str("[REDACTED]");
            redaction_count += 1;
        } else {
            output.push_str(line_without_newline);
        }
        if line.ends_with('\n') {
            output.push('\n');
        }
        if output.len() > policy.max_output_bytes {
            return Err("sanitized evidence exceeds configured output byte limit");
        }
    }

    Ok(SanitizedEvidence {
        content_sha256: digest,
        original_bytes: bytes.len(),
        redacted_bytes: output.len(),
        redaction_count,
        sanitized_text: output,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_absolute_parent_and_platform_separator_paths() {
        for path in ["/etc/passwd", "../secret", "a/../secret", "a\\..\\secret", ""] {
            assert!(validate_relative_resource_path(path).is_err(), "accepted {path:?}");
        }
    }

    #[test]
    fn accepts_simple_relative_resource_path() {
        assert!(validate_relative_resource_path("artifact:build/output.json").is_ok());
    }

    #[test]
    fn redacts_credentials_and_returns_digest_not_original_evidence() {
        let input = b"service=ok\napi_key=sk-example\nauthorization: Bearer abc123\n";
        let result = sanitize_evidence(input, &EvidenceReadPolicy::default()).unwrap();
        assert_eq!(result.redaction_count, 2);
        assert!(!result.sanitized_text.contains("sk-example"));
        assert!(!result.sanitized_text.contains("abc123"));
        assert_eq!(result.original_bytes, input.len());
        assert_ne!(result.content_sha256, [0; 32]);
    }

    #[test]
    fn redacts_mixed_case_credentials_and_preserves_safe_prefix_and_newlines() {
        let input = b"status=ok APIKEY=legacy-secret\nToken=second-secret\npassword=third-secret\n";
        let result = sanitize_evidence(input, &EvidenceReadPolicy::default()).unwrap();
        assert_eq!(result.redaction_count, 3);
        assert!(result.sanitized_text.starts_with("status=ok APIKEY=[REDACTED]\n"));
        assert!(result.sanitized_text.ends_with("\n"));
        for secret in ["legacy-secret", "second-secret", "third-secret"] {
            assert!(!result.sanitized_text.contains(secret));
        }
    }

    #[test]
    fn redacts_secret_marker_and_multiple_credentials_on_same_line() {
        let input = b"prefix=ok secret=first-secret token=second-secret password=third-secret\\r\\napi_key=fourth-secret\\nauthorization: bearer fifth-secret\\n";
        let result = sanitize_evidence(input, &EvidenceReadPolicy::default()).unwrap();
        assert_eq!(result.redaction_count, 3);
        for secret in [
            "first-secret",
            "second-secret",
            "third-secret",
            "fourth-secret",
            "fifth-secret",
        ] {
            assert!(!result.sanitized_text.contains(secret), "persisted secret {secret}");
        }
        assert!(result.sanitized_text.contains("prefix=ok secret=[REDACTED]"));
        assert!(result.sanitized_text.contains("api_key=[REDACTED]"));
        assert!(result.sanitized_text.contains("authorization: bearer [REDACTED]"));
        assert_eq!(result.original_bytes, input.len());
        assert_eq!(result.redacted_bytes, result.sanitized_text.len());
    }

    #[test]
    fn enforces_input_and_output_limits_and_rejects_invalid_utf8() {
        let policy = EvidenceReadPolicy { max_input_bytes: 3, max_output_bytes: 3 };
        assert!(sanitize_evidence(b"four", &policy).is_err());
        assert!(sanitize_evidence(b"abc", &policy).is_ok());
        assert!(sanitize_evidence(&[0xff], &EvidenceReadPolicy::default()).is_err());
    }
}
