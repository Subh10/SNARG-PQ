//! Conservative lexical detection of cryptographic Rust crate-path references.
//!
//! This is syntax evidence only. It does not resolve imports/aliases, type-check code,
//! establish call reachability, or prove that referenced code executes.

use crate::cargo::{CargoDependency, CargoParseError};
use crate::classification_registry::classify_package;
use crate::inventory::{DependencyScope, EvidenceType};

const MAX_SOURCE_BYTES: usize = 16 * 1024 * 1024;

/// Find recognized crate-root paths such as `ml_kem::...` in Rust source text.
/// Comments and string literals are masked before matching to reduce false positives.
pub fn parse_rust_source(
    input: &str,
    evidence_path: &str,
) -> Result<Vec<CargoDependency>, CargoParseError> {
    if input.len() > MAX_SOURCE_BYTES {
        return Err(CargoParseError::new("Rust source exceeds 16 MiB limit"));
    }
    if evidence_path.trim().is_empty()
        || evidence_path.starts_with('/')
        || evidence_path.split('/').any(|part| part == "..")
        || evidence_path.contains('\\')
    {
        return Err(CargoParseError::new(
            "evidence path must be a non-empty repository-relative path",
        ));
    }

    let code = mask_comments_and_strings(input);
    let bytes = code.as_bytes();
    let mut findings = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut index = 0;

    while index < bytes.len() {
        if is_ident_start(bytes[index]) {
            let start = index;
            index += 1;
            while index < bytes.len() && is_ident_continue(bytes[index]) {
                index += 1;
            }
            let identifier = &code[start..index];
            let mut next = index;
            while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                next += 1;
            }
            if bytes.get(next..next + 2) == Some(b"::") && !is_nested_path_segment(bytes, start) {
                if let Some(package) = package_for_crate_identifier(identifier) {
                    let line = input[..start].bytes().filter(|byte| *byte == b'\n').count() + 1;
                    if seen.insert((package.to_owned(), line)) {
                        findings.push(CargoDependency {
                            package: package.to_owned(),
                            version: None,
                            scope: DependencyScope::Unknown,
                            evidence_type: EvidenceType::SourceApiReference,
                            evidence_path: format!("{evidence_path}#L{line}"),
                        });
                    }
                }
            }
        } else {
            index += 1;
        }
    }

    findings.sort_by(|a, b| (&a.package, &a.evidence_path).cmp(&(&b.package, &b.evidence_path)));
    Ok(findings)
}

fn is_nested_path_segment(bytes: &[u8], identifier_start: usize) -> bool {
    // A recognized name preceded by another path segment (for example,
    // wrapper::ml_kem::Type) is not evidence of a crate-root reference.
    let mut cursor = identifier_start;
    while cursor > 0 && bytes[cursor - 1].is_ascii_whitespace() {
        cursor -= 1;
    }
    if cursor < 2 || &bytes[cursor - 2..cursor] != b"::" {
        return false;
    }
    cursor -= 2;
    while cursor > 0 && bytes[cursor - 1].is_ascii_whitespace() {
        cursor -= 1;
    }
    cursor > 0 && is_ident_continue(bytes[cursor - 1])
}

fn package_for_crate_identifier(identifier: &str) -> Option<&'static str> {
    const PACKAGES: &[&str] = &[
        "ml-kem",
        "ml-dsa",
        "slh-dsa",
        "fips203",
        "libcrux-ml-kem",
        "libcrux-ml-dsa",
        "rsa",
        "ed25519-dalek",
        "x25519-dalek",
        "p256",
        "p384",
        "p521",
        "k256",
        "curve25519-dalek",
    ];
    PACKAGES.iter().copied().find(|package| {
        package.replace('-', "_") == identifier && classify_package(package).is_some()
    })
}

fn is_ident_start(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphabetic()
}

fn is_ident_continue(byte: u8) -> bool {
    is_ident_start(byte) || byte.is_ascii_digit()
}

/// Replace comments and string contents with spaces while preserving byte offsets/newlines.
fn mask_comments_and_strings(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = bytes.to_vec();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index..].starts_with(b"//") {
            let start = index;
            index += 2;
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            mask_range(&mut output, start, index);
        } else if bytes[index..].starts_with(b"/*") {
            let start = index;
            index += 2;
            let mut depth = 1usize;
            while index < bytes.len() && depth > 0 {
                if bytes[index..].starts_with(b"/*") {
                    depth += 1;
                    index += 2;
                } else if bytes[index..].starts_with(b"*/") {
                    depth -= 1;
                    index += 2;
                } else {
                    index += 1;
                }
            }
            mask_range(&mut output, start, index);
        } else if bytes[index] == b'"' {
            let start = index;
            index += 1;
            while index < bytes.len() {
                if bytes[index] == b'\\' {
                    index = (index + 2).min(bytes.len());
                } else if bytes[index] == b'"' {
                    index += 1;
                    break;
                } else {
                    index += 1;
                }
            }
            mask_range(&mut output, start, index);
        } else if bytes[index] == b'r' {
            let start = index;
            let mut quote = index + 1;
            while quote < bytes.len() && bytes[quote] == b'#' {
                quote += 1;
            }
            if quote < bytes.len() && bytes[quote] == b'"' {
                let hashes = quote - index - 1;
                index = quote + 1;
                while index < bytes.len() {
                    if bytes[index] == b'"'
                        && bytes.get(index + 1..index + 1 + hashes) == Some(&vec![b'#'; hashes][..])
                    {
                        index += hashes + 1;
                        break;
                    }
                    index += 1;
                }
                mask_range(&mut output, start, index);
            } else {
                index += 1;
            }
        } else {
            index += 1;
        }
    }
    // All replacement bytes are ASCII spaces, preserving UTF-8 validity.
    String::from_utf8(output).expect("masking preserves UTF-8")
}

fn mask_range(output: &mut [u8], start: usize, end: usize) {
    for byte in &mut output[start..end] {
        if *byte != b'\n' && *byte != b'\r' {
            *byte = b' ';
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_supported_crate_paths_with_line_evidence() {
        let source = "use ml_kem::MlKem768;\nfn f() { let _ = rsa::RsaPrivateKey; }\n";
        let findings = parse_rust_source(source, "src/lib.rs").unwrap();
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .any(|item| item.package == "ml-kem" && item.evidence_path == "src/lib.rs#L1")
        );
        assert!(
            findings
                .iter()
                .any(|item| item.package == "rsa" && item.evidence_path == "src/lib.rs#L2")
        );
        assert!(
            findings
                .iter()
                .all(|item| item.evidence_type == EvidenceType::SourceApiReference)
        );
    }

    #[test]
    fn nested_module_segments_are_not_mistaken_for_crate_roots() {
        for source in [
            "wrapper::ml_kem::LocalModuleType",
            "outer :: inner :: rsa :: LocalKey",
            "module::curve25519_dalek::Scalar",
        ] {
            assert!(
                parse_rust_source(source, "src/lib.rs").unwrap().is_empty(),
                "unexpected crate-root finding for {source}"
            );
        }
    }

    #[test]
    fn absolute_crate_paths_remain_detectable() {
        let findings = parse_rust_source("::ml_kem::MlKem768", "src/lib.rs").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].package, "ml-kem");
    }

    #[test]
    fn ignores_comments_and_string_literals() {
        let source = r####"
            // ml_kem::Fake
            /* rsa::Fake /* nested */ still comment */
            const TEXT: &str = "ed25519_dalek::Fake";
            const RAW: &str = r###"x25519_dalek::Fake"###;
            fn real() { p256::SecretKey; }
        "####;
        let findings = parse_rust_source(source, "src/main.rs").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].package, "p256");
    }

    #[test]
    fn unknown_crate_paths_are_not_classified() {
        let findings = parse_rust_source("use unknown_crypto::Thing;", "src/lib.rs").unwrap();
        assert!(findings.is_empty());
    }

    #[test]
    fn labelled_source_corpus_reports_detection_metrics() {
        // Small, hand-labelled lexical corpus. These metrics describe only this
        // fixture set; they are not estimates of real-world scanner accuracy.
        let cases: &[(&str, Option<&str>)] = &[
            ("use ml_kem::MlKem768;", Some("ml-kem")),
            ("use ml_dsa::MlDsa44;", Some("ml-dsa")),
            ("let key = slh_dsa::SigningKey;", Some("slh-dsa")),
            ("fips203 :: MlKem768", Some("fips203")),
            ("libcrux_ml_kem::MlKem768", Some("libcrux-ml-kem")),
            ("libcrux_ml_dsa::SigningKey", Some("libcrux-ml-dsa")),
            ("rsa::RsaPrivateKey", Some("rsa")),
            ("ed25519_dalek :: SigningKey", Some("ed25519-dalek")),
            ("x25519_dalek::PublicKey", Some("x25519-dalek")),
            ("p256::SecretKey", Some("p256")),
            ("p384::SecretKey", Some("p384")),
            ("p521::SecretKey", Some("p521")),
            ("k256::SecretKey", Some("k256")),
            ("curve25519_dalek::scalar::Scalar", Some("curve25519-dalek")),
            ("// ml_kem::CommentOnly", None),
            ("/* rsa::CommentOnly */", None),
            ("const S: &str = \"ml_kem::StringOnly\";", None),
            ("const S: &str = r###\"rsa::RawStringOnly\"###;", None),
            ("use unknown_crypto::Thing;", None),
            ("use ml_kem_helpers::Thing;", None),
            ("let name = \"ed25519_dalek\";", None),
            ("// p256::CommentOnly\\nlet value = 1;", None),
            ("wrapper::ml_kem::LocalModuleType", None),
            ("outer::inner::rsa::LocalKey", None),
        ];

        let (mut true_positive, mut false_positive, mut false_negative, mut true_negative) =
            (0usize, 0usize, 0usize, 0usize);
        for (source, expected_package) in cases {
            let actual = parse_rust_source(source, "corpus.rs").unwrap();
            let detected = actual.first().map(|finding| finding.package.as_str());
            match (*expected_package, detected) {
                (Some(expected), Some(found)) if expected == found => true_positive += 1,
                (Some(_), _) => false_negative += 1,
                (None, Some(_)) => false_positive += 1,
                (None, None) => true_negative += 1,
            }
        }

        assert_eq!(
            (true_positive, false_positive, false_negative, true_negative),
            (14, 0, 0, 10),
            "labelled lexical corpus changed; review any detection regression"
        );
    }

    #[test]
    fn ignores_byte_and_raw_byte_string_contents() {
        let source = r####"
            const BYTE: &[u8] = b"ml_kem::Fake";
            const RAW_BYTE: &[u8] = br###"rsa::Fake"###;
            fn real() { ml_kem::MlKem768; }
        "####;
        let findings = parse_rust_source(source, "src/bytes.rs").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].package, "ml-kem");
    }

    #[test]
    fn handles_lifetimes_character_literals_and_raw_identifiers() {
        let source = r#"struct Item<'a> { value: &'a str }
const QUOTE: char = '\''; 
use r#ml_kem::MlKem768;"#;
        let findings = parse_rust_source(source, "src/identifiers.rs").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].package, "ml-kem");
        assert_eq!(findings[0].evidence_path, "src/identifiers.rs#L3");
    }

    #[test]
    fn records_correct_lines_with_crlf_and_unicode() {
        let source = "// café\r\nlet label = \"naïve\";\r\nuse rsa::RsaPrivateKey;";
        let findings = parse_rust_source(source, "src/unicode.rs").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].package, "rsa");
        assert_eq!(findings[0].evidence_path, "src/unicode.rs#L3");
    }

    #[test]
    fn detects_paths_inside_macro_token_streams_as_syntax_evidence() {
        let source = "macro_rules! use_crypto { () => { ml_kem::MlKem768 }; }";
        let findings = parse_rust_source(source, "src/macros.rs").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].package, "ml-kem");
    }

    #[test]
    fn rejects_unsafe_paths_and_oversized_input() {
        assert!(parse_rust_source("rsa::Key", "../src/lib.rs").is_err());
        assert!(parse_rust_source(&"x".repeat(MAX_SOURCE_BYTES + 1), "src/lib.rs").is_err());
    }
}
