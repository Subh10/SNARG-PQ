//! Live OpenBao Transit integration test.
//!
//! Run against a disposable OpenBao instance with a Transit key and a narrowly
//! scoped token. See docs/OPENBAO_TRANSIT_DEPLOYMENT.md for provisioning.
//!
//! Required environment:
//! SNARG_OPENBAO_ADDR, SNARG_OPENBAO_TOKEN, SNARG_OPENBAO_TENANT_ID,
//! SNARG_OPENBAO_KEY_NAME, SNARG_OPENBAO_KEY_ID (UUID),
//! SNARG_OPENBAO_KEY_VERSION (positive integer).

use aegis_pq_rustls_hybrid_tls13_harness::{
    evidence_envelope_encryption::{EvidenceAad, EvidenceDekProvider},
    openbao_transit_kms::OpenBaoTransitDekProvider,
};
use std::time::Duration;
use uuid::Uuid;

#[test]
#[ignore = "requires a live disposable OpenBao Transit instance; see deployment guide"]
fn live_transit_wrap_unwrap_round_trip_and_authenticates_context() {
    let address = std::env::var("SNARG_OPENBAO_ADDR").expect("SNARG_OPENBAO_ADDR is required");
    let token = std::env::var("SNARG_OPENBAO_TOKEN").expect("SNARG_OPENBAO_TOKEN is required");
    let tenant = std::env::var("SNARG_OPENBAO_TENANT_ID").expect("SNARG_OPENBAO_TENANT_ID is required");
    let key_name = std::env::var("SNARG_OPENBAO_KEY_NAME").expect("SNARG_OPENBAO_KEY_NAME is required");
    let key_id = Uuid::parse_str(&std::env::var("SNARG_OPENBAO_KEY_ID").expect("SNARG_OPENBAO_KEY_ID is required"))
        .expect("SNARG_OPENBAO_KEY_ID must be a UUID");
    let key_version: u32 = std::env::var("SNARG_OPENBAO_KEY_VERSION")
        .expect("SNARG_OPENBAO_KEY_VERSION is required")
        .parse()
        .expect("SNARG_OPENBAO_KEY_VERSION must be a positive integer");
    assert!(key_version > 0);

    let provider = OpenBaoTransitDekProvider::new(
        &address, "transit", &key_name, &tenant, token, Duration::from_secs(5),
    ).expect("valid OpenBao configuration");

    let aad = EvidenceAad {
        tenant_id: tenant,
        result_id: Uuid::from_u128(1),
        run_id: Uuid::from_u128(2),
        grant_id: Uuid::from_u128(3),
        resource_path: "integration-test:evidence".into(),
        key_id,
        key_version,
    };
    let dek = [0x5au8; 32];
    let wrapped = provider.wrap_dek(&aad, &dek).expect("Transit encrypt should wrap the DEK");
    assert!(!wrapped.is_empty());
    assert_eq!(provider.unwrap_dek(&aad, &wrapped).expect("Transit decrypt should unwrap the DEK"), dek);

    let mut wrong_context = aad.clone();
    wrong_context.resource_path.push_str("/tampered");
    assert!(
        provider.unwrap_dek(&wrong_context, &wrapped).is_err(),
        "Transit associated_data must prevent unwrapping under a different evidence context"
    );
}
