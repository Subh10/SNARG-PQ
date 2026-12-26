//! Isolated PostgreSQL Ed25519 verifier provider spike.
//!
//! This extension exposes signature verification only. It does not parse
//! caller identity, issue challenges, create transaction bindings, or hold
//! private keys. Canonical payload validation and signature verification are
//! delegated to the shared SNARG-PQ v1 implementation.

use pgrx::prelude::*;
use snarg_pq_core::tenant_assertion_v1;

pgrx::pg_module_magic!();

/// Verify a complete binary Tenant Assertion v1 payload.
///
/// Inputs are PostgreSQL bytea values: exact payload bytes, a 32-byte Ed25519
/// public key, and a 64-byte detached signature. The shared core implementation
/// validates the complete v1 envelope and verifies the domain prefix plus the
/// exact payload bytes without parsing and re-serializing signed bytes.
///
/// Invalid input returns false rather than exposing parser or crypto details
/// through SQL errors. This function is not itself an authorization decision.
#[pg_extern(immutable, strict, parallel_safe)]
fn snarg_pq_verify_tenant_assertion_v1(
    payload: Vec<u8>,
    public_key: Vec<u8>,
    signature: Vec<u8>,
) -> bool {
    tenant_assertion_v1::verify_detached(&payload, &public_key, &signature).is_ok()
}

#[cfg(any(test, feature = "pg_test"))]
#[pg_schema]
mod tests {
    use pgrx::prelude::*;

    use super::snarg_pq_verify_tenant_assertion_v1;

    const PAYLOAD_HEX: &str = "534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f";
    const PUBLIC_KEY_HEX: &str = "ebc198b8b8bfae7723278c3b31629f29de72829797ccc8c2ccce6d9436a4cff2";
    const SIGNATURE_HEX: &str = "d0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01";

    fn vector() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        (
            hex::decode(PAYLOAD_HEX).expect("valid payload fixture"),
            hex::decode(PUBLIC_KEY_HEX).expect("valid public key fixture"),
            hex::decode(SIGNATURE_HEX).expect("valid signature fixture"),
        )
    }

    #[pg_test]
    fn verifies_the_shared_199_byte_v1_positive_vector() {
        let (payload, public_key, signature) = vector();
        assert_eq!(payload.len(), 199);
        assert!(snarg_pq_verify_tenant_assertion_v1(payload, public_key, signature));
    }

    #[pg_test]
    fn rejects_one_byte_payload_tampering() {
        let (mut payload, public_key, signature) = vector();
        payload[12] ^= 1;
        assert!(!snarg_pq_verify_tenant_assertion_v1(payload, public_key, signature));
    }

    #[pg_test]
    fn rejects_invalid_public_key_and_signature_lengths() {
        let (payload, mut public_key, signature) = vector();
        public_key.pop();
        assert!(!snarg_pq_verify_tenant_assertion_v1(
            payload.clone(), public_key, signature.clone()
        ));

        let mut short_signature = signature;
        short_signature.pop();
        assert!(!snarg_pq_verify_tenant_assertion_v1(
            payload, vector().1, short_signature
        ));
    }
    #[pg_test]
    fn runtime_role_is_denied_direct_provider_execution_and_extension_ownership() {
        Spi::run(
            "CREATE ROLE snarg_pq_runtime_boundary_test              NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT",
        )
        .expect("create isolated runtime test role");

        Spi::run(include_str!("../sql/runtime_privilege_hardening.sql"))
            .expect("apply provider execute hardening");

        let boundary_holds = Spi::get_one::<bool>(
            "SELECT NOT r.rolsuper              AND NOT has_database_privilege(r.rolname, current_database(), 'CREATE')              AND NOT has_function_privilege(r.rolname, p.oid, 'EXECUTE')              AND p.proowner <> r.oid              AND e.extowner <> r.oid              AND NOT pg_has_role(r.oid, e.extowner, 'MEMBER')              AND v.superuser              FROM pg_roles r              JOIN pg_proc p ON p.oid =                  'public.snarg_pq_verify_tenant_assertion_v1(bytea,bytea,bytea)'::regprocedure              JOIN pg_extension e ON e.extname = 'snarg_pq_ed25519'              JOIN pg_available_extension_versions v                ON v.name = 'snarg_pq_ed25519' AND v.version = '0.1.0'              WHERE r.rolname = 'snarg_pq_runtime_boundary_test'",
        )
        .expect("query provider privilege boundary")
        .expect("runtime role and provider extension must exist");

        assert!(
            boundary_holds,
            "runtime role must not own, install, or directly execute the provider"
        );

        // Exercise the actual privilege boundary, not only catalog metadata.
        // The valid vector must still be rejected after switching to the app role.
        Spi::run("SET ROLE snarg_pq_runtime_boundary_test")
            .expect("switch to least-privilege runtime role");
        Spi::run(
            "DO $snarg$ BEGIN \
             PERFORM public.snarg_pq_verify_tenant_assertion_v1(\
                 decode('534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f', 'hex'), \
                 decode('ebc198b8b8bfae7723278c3b31629f29de72829797ccc8c2ccce6d9436a4cff2', 'hex'), \
                 decode('d0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01', 'hex')); \
             RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'runtime role unexpectedly executed low-level verifier'; \
             EXCEPTION WHEN insufficient_privilege THEN NULL; \
             END $snarg$;",
        )
        .expect("runtime role must receive insufficient_privilege on direct call");
        Spi::run("RESET ROLE").expect("restore extension test role");
    }

}

#[cfg(test)]
pub mod pg_test {
    pub fn setup(_options: Vec<&str>) {}
    pub fn postgresql_conf_options() -> Vec<&'static str> {
        Vec::new()
    }
}
