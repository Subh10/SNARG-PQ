//! ML-KEM-768 decapsulation known-answer tests from the pinned NIST ACVP FIPS 203 corpus.
//!
//! The upstream decapsulation vectors provide legacy expanded private-key encodings.
//! This compatibility parser is used only in this test and is not a production format.

#![cfg(feature = "ml-kem-nist-vectors")]

use ml_kem::{
    ExpandedKeyEncoding,
    array::ArrayN,
    kem::Decapsulate,
    ml_kem_768::{Ciphertext, DecapsulationKey},
};
use serde::Deserialize;
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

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
    dk: String,
    c: String,
    k: String,
}

fn implicit_rejection_secret(z: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    // FIPS 203: J(z || c) = SHAKE256(z || c, 32).
    let mut hasher = Shake256::default();
    hasher.update(z);
    hasher.update(ciphertext);
    let mut reader = hasher.finalize_xof();
    let mut output = [0u8; 32];
    reader.read(&mut output);
    output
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
#[allow(deprecated)]
fn nist_fips203_ml_kem_768_decapsulation_vectors_match() {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "vectors/ml_kem_768_decapsulation_fips203.json"
    ))
    .expect("valid pinned NIST fixture");

    assert_eq!(fixture.revision, "FIPS203");
    assert_eq!(fixture.parameter_set, "ML-KEM-768");
    assert_eq!(fixture.tg_id, 5);
    assert_eq!(
        fixture.upstream_commit,
        "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
    );
    assert_eq!(fixture.tests.len(), 10, "expected complete tgId 5 group");

    let mut implicit_rejection_cases = 0usize;
    let mut valid_decapsulation_cases = 0usize;

    for vector in fixture.tests {
        let dk_bytes = decode_hex(&vector.dk);
        let ciphertext_bytes = decode_hex(&vector.c);
        let expected_shared_secret = decode_hex(&vector.k);

        let dk_encoded = ArrayN::<u8, 2400>::try_from(dk_bytes.as_slice()).unwrap_or_else(|_| {
            panic!(
                "tcId {}: decapsulation key must be 2400 bytes",
                vector.tc_id
            )
        });
        let dk = DecapsulationKey::from_expanded_bytes(&dk_encoded).unwrap_or_else(|_| {
            panic!("tcId {}: invalid expanded decapsulation key", vector.tc_id)
        });
        let ciphertext = Ciphertext::try_from(ciphertext_bytes.as_slice())
            .unwrap_or_else(|_| panic!("tcId {}: invalid ciphertext length", vector.tc_id));

        let shared_secret = dk.decapsulate(&ciphertext);

        // The expanded FIPS 203 decapsulation key ends with the 32-byte z value.
        // Compare the NIST expected result with J(z || c) to positively identify
        // cases that exercised implicit rejection, without exposing a validity flag.
        let z = &dk_bytes[2368..2400];
        let fallback_secret = implicit_rejection_secret(z, &ciphertext_bytes);
        if expected_shared_secret.as_slice() == fallback_secret {
            implicit_rejection_cases += 1;
        } else {
            valid_decapsulation_cases += 1;
        }

        assert_eq!(
            shared_secret.as_slice(),
            expected_shared_secret.as_slice(),
            "tcId {}: decapsulated shared secret mismatch",
            vector.tc_id
        );
    }

    assert!(
        implicit_rejection_cases > 0,
        "NIST decapsulation VAL group must exercise implicit rejection"
    );
    assert!(
        valid_decapsulation_cases > 0,
        "NIST decapsulation VAL group must exercise valid decapsulation"
    );
}
