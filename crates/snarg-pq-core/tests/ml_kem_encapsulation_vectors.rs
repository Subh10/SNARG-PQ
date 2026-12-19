//! Deterministic ML-KEM-768 encapsulation known-answer tests.
//!
//! Vector provenance is recorded in the fixture and validation plan.
//! The deterministic encapsulation API is enabled only by the dedicated
//! ml-kem-nist-vectors feature; never use it with production randomness.

#![cfg(feature = "ml-kem-nist-vectors")]

use ml_kem::{EncapsulationKey, MlKem768, array::ArrayN, kem::TryKeyInit};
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
    m: String,
    c: String,
    k: String,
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
fn nist_fips203_ml_kem_768_encapsulation_vectors_match() {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "vectors/ml_kem_768_encapsulation_fips203.json"
    ))
    .expect("valid pinned NIST fixture");

    assert_eq!(fixture.revision, "FIPS203");
    assert_eq!(fixture.parameter_set, "ML-KEM-768");
    assert_eq!(fixture.tg_id, 2);
    assert_eq!(
        fixture.upstream_commit,
        "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
    );
    assert_eq!(fixture.tests.len(), 25, "expected complete tgId 2 group");

    for vector in fixture.tests {
        let ek_bytes = decode_hex(&vector.ek);
        let randomness_bytes = decode_hex(&vector.m);
        let expected_ciphertext = decode_hex(&vector.c);
        let expected_shared_secret = decode_hex(&vector.k);

        let ek = EncapsulationKey::<MlKem768>::new_from_slice(&ek_bytes)
            .unwrap_or_else(|_| panic!("tcId {}: invalid encapsulation key", vector.tc_id));
        let randomness = ArrayN::<u8, 32>::try_from(randomness_bytes.as_slice())
            .unwrap_or_else(|_| panic!("tcId {}: m must be 32 bytes", vector.tc_id));

        let (ciphertext, shared_secret) = ek.encapsulate_deterministic(&randomness);

        assert_eq!(
            ciphertext.as_slice(),
            expected_ciphertext.as_slice(),
            "tcId {}: ciphertext mismatch",
            vector.tc_id
        );
        assert_eq!(
            shared_secret.as_slice(),
            expected_shared_secret.as_slice(),
            "tcId {}: shared secret mismatch",
            vector.tc_id
        );
    }
}
