//! NIST FIPS 203 ML-KEM-768 encapsulation-key validation vectors.

#![cfg(feature = "ml-kem-nist-vectors")]

use ml_kem::{EncapsulationKey, MlKem768, kem::TryKeyInit};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fixture {
    revision: String,
    upstream_commit: String,
    tg_id: u32,
    parameter_set: String,
    tests: Vec<Vector>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vector {
    tc_id: u32,
    ek: String,
    test_passed: bool,
}

fn decode_hex(input: &str) -> Vec<u8> {
    assert_eq!(input.len() % 2, 0, "hex string has odd length");
    input
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16).expect("hex digit");
            let low = (pair[1] as char).to_digit(16).expect("hex digit");
            ((high << 4) | low) as u8
        })
        .collect()
}

#[test]
fn nist_fips203_ml_kem_768_encapsulation_key_check_vectors_match() {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "vectors/ml_kem_768_encapsulation_key_check_fips203.json"
    ))
    .expect("valid pinned NIST fixture");

    assert_eq!(fixture.revision, "FIPS203");
    assert_eq!(fixture.parameter_set, "ML-KEM-768");
    assert_eq!(fixture.tg_id, 10);
    assert_eq!(
        fixture.upstream_commit,
        "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
    );
    assert_eq!(fixture.tests.len(), 10, "expected complete tgId 10 group");

    for vector in fixture.tests {
        let key_bytes = decode_hex(&vector.ek);
        let result = EncapsulationKey::<MlKem768>::new_from_slice(&key_bytes);

        assert_eq!(
            result.is_ok(),
            vector.test_passed,
            "tcId {}: encapsulation-key check result mismatch",
            vector.tc_id
        );
    }
}
