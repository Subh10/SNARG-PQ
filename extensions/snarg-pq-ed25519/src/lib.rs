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

/// Extract the exact trust-anchor lookup tuple from a canonical Tenant Assertion v1 payload.
///
/// This is a parsing helper only: the returned issuer, key ID, and audience are
/// untrusted selectors until a protected verifier resolves them against the
/// database registry. It deliberately returns no public key and makes no
/// authentication or authorization decision. Malformed payloads return NULL.
#[pg_extern(immutable, strict, parallel_safe)]
fn snarg_pq_tenant_assertion_v1_scope(payload: Vec<u8>) -> Option<Vec<String>> {
    tenant_assertion_v1::TenantAssertionV1::decode(&payload)
        .ok()
        .map(|claims| vec![claims.issuer, claims.key_id, claims.audience])
}

/// Extract the signed backend PID and top-level transaction claim without lossy conversion.
///
/// Decimal strings preserve the complete unsigned u32/u64 ranges across the SQL
/// boundary. These are untrusted signed claims; callers must compare them with
/// values independently derived from the current PostgreSQL transaction.
#[pg_extern(immutable, strict, parallel_safe)]
fn snarg_pq_tenant_assertion_v1_execution_context(payload: Vec<u8>) -> Option<Vec<String>> {
    tenant_assertion_v1::TenantAssertionV1::decode(&payload)
        .ok()
        .map(|claims| vec![claims.backend_pid.to_string(), claims.transaction_id.to_string()])
}

/// Extract every signed Tenant Assertion v1 claim for a protected database verifier.
///
/// This is an untrusted parse result, never proof of identity. Numeric u32/u64
/// claims are decimal strings to preserve their full ranges; byte arrays are
/// lowercase hex. Authenticate the exact original payload before trusting fields.
/// Do not grant this helper to application runtime roles.
#[pg_extern(immutable, strict, parallel_safe)]
fn snarg_pq_tenant_assertion_v1_claims(payload: Vec<u8>) -> Option<Vec<String>> {
    tenant_assertion_v1::TenantAssertionV1::decode(&payload).ok().map(|claims| {
        vec![
            claims.tenant_id,
            claims.subject_id,
            claims.actor_type.to_string(),
            claims.issuer,
            claims.audience,
            claims.key_id,
            claims.operation_scope,
            claims.issued_at.to_string(),
            claims.expires_at.to_string(),
            claims.backend_pid.to_string(),
            claims.transaction_id.to_string(),
            hex::encode(claims.nonce),
            claims.membership_version.to_string(),
            hex::encode(claims.decision_id),
        ]
    })
}

/// Return the SQL-visible version of the installed verifier provider.
/// This is intentionally a small, stable metadata API that can be added by
/// the 0.1.0-to-0.1.1 extension migration and checked after ALTER EXTENSION.
#[pg_extern(immutable, strict, parallel_safe)]
fn snarg_pq_ed25519_provider_version() -> &'static str {
    "0.1.1"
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
    fn extracts_only_the_signed_trust_anchor_scope_tuple() {
        let (payload, _, _) = vector();
        let scope = super::snarg_pq_tenant_assertion_v1_scope(payload).unwrap();
        assert_eq!(scope, vec![
            "https://issuer.example".to_string(),
            "test-key-1".to_string(),
            "snarg-pq-postgresql".to_string(),
        ]);
    }

    #[pg_test]
    fn malformed_payload_has_no_trust_anchor_scope() {
        assert!(super::snarg_pq_tenant_assertion_v1_scope(vec![0; 9]).is_none());
    }

    #[pg_test]
    fn extracts_unsigned_execution_claims_as_exact_decimal_strings() {
        let (payload, _, _) = vector();
        let claims = super::snarg_pq_tenant_assertion_v1_execution_context(payload).unwrap();
        assert_eq!(claims, vec!["4242".to_string(), "987654321".to_string()]);
    }

    #[pg_test]
    fn malformed_payload_has_no_execution_context() {
        assert!(super::snarg_pq_tenant_assertion_v1_execution_context(vec![0; 9]).is_none());
    }

    #[pg_test]
    fn extracts_complete_claims_without_lossy_numeric_conversion() {
        let (payload, _, _) = vector();
        let claims = super::snarg_pq_tenant_assertion_v1_claims(payload).unwrap();
        assert_eq!(claims.len(), 14);
        assert_eq!(claims[0], "tenant-alpha");
        assert_eq!(claims[1], "user-123");
        assert_eq!(claims[2], "1");
        assert_eq!(claims[3], "https://issuer.example");
        assert_eq!(claims[4], "snarg-pq-postgresql");
        assert_eq!(claims[5], "test-key-1");
        assert_eq!(claims[6], "telemetry.events.read");
        assert_eq!(claims[7], "1700000000");
        assert_eq!(claims[8], "1700000060");
        assert_eq!(claims[9], "4242");
        assert_eq!(claims[10], "987654321");
        assert_eq!(claims[11], "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
        assert_eq!(claims[12], "7");
        assert_eq!(claims[13], "102132435465768798a9bacbdcedfe0f");
    }

    #[pg_test]
    fn malformed_payload_has_no_complete_claims() {
        assert!(super::snarg_pq_tenant_assertion_v1_claims(vec![0; 9]).is_none());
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

    // pgrx creates and installs the extension as the test database's bootstrap
    // superuser. This test then proves that a separate non-owner runtime role
    // can execute the verifier but cannot mutate its function, schema, or
    // extension. The same test runs in the existing PG16/PG17 matrix.
    #[pg_test]
    fn least_privilege_runtime_can_verify_but_cannot_mutate_extension() {
        const RUNTIME: &str = "snarg_pq_runtime_gate_test";

        Spi::run(&format!("DROP ROLE IF EXISTS {RUNTIME}")).unwrap();
        Spi::run(&format!("CREATE ROLE {RUNTIME} NOLOGIN")).unwrap();
        Spi::run("CREATE SCHEMA IF NOT EXISTS snarg_runtime_target").unwrap();
        Spi::run(&format!(
            "REVOKE ALL ON FUNCTION public.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea) FROM PUBLIC;
             GRANT USAGE ON SCHEMA public TO {RUNTIME};
             GRANT EXECUTE ON FUNCTION public.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea) TO {RUNTIME}"
        )).unwrap();

        let before = Spi::get_one::<String>(
            "SELECT e.extowner::regrole::text || '|' || n.nspname || '|' ||
                    p.proowner::regrole::text || '|' || COALESCE(p.proacl::text, '')
             FROM pg_extension e
             JOIN pg_namespace n ON n.oid = e.extnamespace
             JOIN pg_proc p ON p.pronamespace = n.oid
             WHERE e.extname = 'snarg_pq_ed25519'
               AND p.proname = 'snarg_pq_verify_tenant_assertion_v1'"
        ).unwrap().expect("extension and verifier must be installed");

        Spi::run(&format!("SET LOCAL ROLE {RUNTIME}")).unwrap();

        let verified = Spi::get_one::<bool>(&format!(
            "SELECT public.snarg_pq_verify_tenant_assertion_v1(
                decode('{PAYLOAD_HEX}', 'hex'),
                decode('{PUBLIC_KEY_HEX}', 'hex'),
                decode('{SIGNATURE_HEX}', 'hex'))"
        )).unwrap().expect("runtime verifier result");
        assert!(verified, "least-privilege runtime must execute the granted verifier");

        // Every block fails the test if the DDL unexpectedly succeeds. The
        // expected PostgreSQL insufficient_privilege condition is SQLSTATE 42501.
        Spi::run(
            "DO $gate$
             BEGIN
               BEGIN
                 EXECUTE 'CREATE OR REPLACE FUNCTION public.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea) RETURNS boolean LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS ''SELECT false''';
                 RAISE EXCEPTION 'runtime unexpectedly replaced verifier';
               EXCEPTION WHEN insufficient_privilege THEN NULL;
               END;
               BEGIN
                 EXECUTE 'ALTER FUNCTION public.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea) IMMUTABLE';
                 RAISE EXCEPTION 'runtime unexpectedly altered verifier';
               EXCEPTION WHEN insufficient_privilege THEN NULL;
               END;
               BEGIN
                 EXECUTE 'DROP FUNCTION public.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea)';
                 RAISE EXCEPTION 'runtime unexpectedly dropped verifier';
               EXCEPTION WHEN insufficient_privilege THEN NULL;
               END;
               BEGIN
                 EXECUTE 'CREATE TABLE public.snarg_runtime_unauthorized (id integer)';
                 RAISE EXCEPTION 'runtime unexpectedly created an object in public schema';
               EXCEPTION WHEN insufficient_privilege THEN NULL;
               END;
               BEGIN
                 EXECUTE 'ALTER EXTENSION snarg_pq_ed25519 SET SCHEMA snarg_runtime_target';
                 RAISE EXCEPTION 'runtime unexpectedly relocated extension';
               EXCEPTION WHEN insufficient_privilege THEN NULL;
               END;
               BEGIN
                 EXECUTE 'DROP EXTENSION snarg_pq_ed25519';
                 RAISE EXCEPTION 'runtime unexpectedly dropped extension';
               EXCEPTION WHEN insufficient_privilege THEN NULL;
               END;
             END
             $gate$"
        ).unwrap();

        Spi::run("RESET ROLE").unwrap();

        let after = Spi::get_one::<String>(
            "SELECT e.extowner::regrole::text || '|' || n.nspname || '|' ||
                    p.proowner::regrole::text || '|' || COALESCE(p.proacl::text, '')
             FROM pg_extension e
             JOIN pg_namespace n ON n.oid = e.extnamespace
             JOIN pg_proc p ON p.pronamespace = n.oid
             WHERE e.extname = 'snarg_pq_ed25519'
               AND p.proname = 'snarg_pq_verify_tenant_assertion_v1'"
        ).unwrap().expect("extension and verifier must remain installed");
        assert_eq!(before, after, "denied DDL must not change owner, schema, or function ACL");

        Spi::run(&format!(
            "REVOKE ALL PRIVILEGES ON SCHEMA public FROM {RUNTIME};
             REVOKE ALL PRIVILEGES ON FUNCTION public.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea) FROM {RUNTIME}"
        )).unwrap();
        Spi::run(&format!("DROP ROLE {RUNTIME}")).unwrap();
        Spi::run("DROP SCHEMA IF EXISTS snarg_runtime_target").unwrap();
    }
}

#[cfg(test)]
pub mod pg_test {
    pub fn setup(_options: Vec<&str>) {}
    pub fn postgresql_conf_options() -> Vec<&'static str> {
        Vec::new()
    }
}
