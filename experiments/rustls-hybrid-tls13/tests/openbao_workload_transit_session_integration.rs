//! End-to-end workload-authenticated OpenBao Transit DEK lifecycle.
//!
//! Runs only against the disposable OpenBao instance provisioned by CI.
use aegis_pq_rustls_hybrid_tls13_harness::{
    evidence_envelope_encryption::{EvidenceAad, EvidenceDekProvider},
    openbao_workload_transit_session::OpenBaoWorkloadTransitSession,
};
use std::time::Duration;
use uuid::Uuid;

#[test]
#[ignore = "requires disposable OpenBao AppRole and Transit server"]
fn workload_login_transit_wrap_unwrap_renew_and_revoke() {
    let address = std::env::var("SNARG_OPENBAO_ADDR").expect("SNARG_OPENBAO_ADDR");
    let role_id = std::env::var("SNARG_OPENBAO_ROLE_ID").expect("SNARG_OPENBAO_ROLE_ID");
    let secret_id = std::env::var("SNARG_OPENBAO_SECRET_ID").expect("SNARG_OPENBAO_SECRET_ID");
    let rotated_secret_id = std::env::var("SNARG_OPENBAO_ROTATED_SECRET_ID").expect("SNARG_OPENBAO_ROTATED_SECRET_ID");
    let tenant_id = "snarg-ci-tenant";

    let mut session = OpenBaoWorkloadTransitSession::new(
        &address,
        role_id,
        secret_id,
        "transit",
        "snarg-ci-key",
        tenant_id,
        Duration::from_secs(5),
    ).expect("valid workload Transit session");

    session.login().expect("AppRole login and Transit provider initialization");
    assert!(session.remaining_lease().is_some_and(|ttl| !ttl.is_zero()));

    let aad = EvidenceAad {
        tenant_id: tenant_id.to_owned(),
        result_id: Uuid::new_v4(),
        run_id: Uuid::new_v4(),
        grant_id: Uuid::new_v4(),
        resource_path: "evidence/ci/sample.json".to_owned(),
        key_id: Uuid::new_v4(),
        key_version: 1,
    };
    let dek = [0x5au8; 32];
    let wrapped = session.wrap_dek(&aad, &dek).expect("Transit encrypt DEK");
    assert!(!wrapped.is_empty());
    let unwrapped = session.unwrap_dek(&aad, &wrapped).expect("Transit decrypt DEK");
    assert_eq!(unwrapped, dek);

    let mut wrong_tenant = aad.clone();
    wrong_tenant.tenant_id = "another-tenant".to_owned();
    assert!(session.unwrap_dek(&wrong_tenant, &wrapped).is_err());

    assert!(session.rotate_credentials(
        "snarg-ci-role".to_owned(),
        rotated_secret_id,
    ).expect("rotate to newly delivered AppRole SecretID"), "old workload token should be revoked after promotion");
    assert!(session.wrap_dek(&aad, &dek).is_ok(), "new credential session must remain usable");

    assert!(session.rotate_credentials(
        "invalid-role".to_owned(),
        "invalid-secret".to_owned(),
    ).is_err(), "failed replacement credentials must not replace the active session");

    assert_eq!(session.renew_or_reauthenticate().expect("renew or safely reauthenticate"),
        aegis_pq_rustls_hybrid_tls13_harness::openbao_workload_transit_session::LeaseRecovery::Renewed);
    let wrapped_after_renewal = session.wrap_dek(&aad, &dek)
        .expect("Transit encrypt after lease recovery");
    assert_eq!(
        session.unwrap_dek(&aad, &wrapped_after_renewal).expect("Transit decrypt after renewal"),
        dek,
    );

    session.revoke().expect("revoke workload token");
    assert!(session.wrap_dek(&aad, &dek).is_err(), "revoked session must fail closed");
}
