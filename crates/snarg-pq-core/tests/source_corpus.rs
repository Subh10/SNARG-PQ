//! Regression checks against short, attributed excerpts from pinned public Rust repositories.

use aegis_pq_core::source::parse_rust_source;

#[test]
fn detects_crypto_paths_in_pinned_upstream_source_excerpts() {
    let cases = [
        (
            "ml-dsa/benches/ml_dsa.rs",
            include_str!("../../../tests/fixtures/source-corpus/ml_dsa.rs"),
            "ml-dsa",
        ),
        (
            "marvin-toolkit/src/main.rs",
            include_str!("../../../tests/fixtures/source-corpus/rsa.rs"),
            "rsa",
        ),
        (
            "benches/x25519.rs",
            include_str!("../../../tests/fixtures/source-corpus/x25519.rs"),
            "x25519-dalek",
        ),
        (
            "src/kx.rs",
            include_str!("../../../tests/fixtures/source-corpus/ml_kem.rs"),
            "ml-kem",
        ),
    ];

    for (path, source, expected_package) in cases {
        let findings = parse_rust_source(source, path).expect("fixture should parse");
        assert!(
            findings
                .iter()
                .any(|finding| finding.package == expected_package),
            "expected {expected_package} in {path}; got {findings:?}"
        );
    }
}

#[test]
fn ignores_crypto_paths_that_appear_only_in_upstream_documentation_comments() {
    let docs_only =
        "//! Example: use ml_dsa::{MlDsa65, SigningKey};\n/// Example: rsa::PrivateKey\n";
    assert!(
        parse_rust_source(docs_only, "src/lib.rs")
            .unwrap()
            .is_empty()
    );
}
