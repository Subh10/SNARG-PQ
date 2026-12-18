//! Live OpenBao AppRole login/renew/revoke integration test.
//!
//! The CI workflow provisions a disposable OpenBao dev server and a one-use
//! test AppRole. Never point this test at a production OpenBao cluster.

use snarg_pq_rustls_hybrid_tls13_harness::openbao_workload_auth::OpenBaoAppRoleAuth;
use std::time::Duration;

#[test]
#[ignore = "requires a disposable OpenBao server; run via openbao-auth-integration workflow"]
fn approle_login_renew_and_revoke_lifecycle() {
    let address = std::env::var("SNARG_OPENBAO_ADDR").expect("SNARG_OPENBAO_ADDR is required");
    let role_id = std::env::var("SNARG_OPENBAO_ROLE_ID").expect("SNARG_OPENBAO_ROLE_ID is required");
    let secret_id = std::env::var("SNARG_OPENBAO_SECRET_ID").expect("SNARG_OPENBAO_SECRET_ID is required");

    let auth = OpenBaoAppRoleAuth::new(
        &address,
        role_id,
        secret_id,
        Duration::from_secs(5),
    )
    .expect("valid disposable OpenBao AppRole configuration");

    let initial = auth.login().expect("AppRole login must issue a token");
    assert!(initial.renewable(), "test role must issue renewable tokens");
    assert!(!initial.remaining().is_zero());

    let renewed = auth.renew(&initial).expect("renew-self must return a fresh lease");
    assert!(renewed.renewable());
    assert!(!renewed.remaining().is_zero());

    auth.revoke(&renewed).expect("revoke-self must succeed");

    assert!(
        auth.renew(&renewed).is_err(),
        "a revoked token must not be renewable"
    );
}
