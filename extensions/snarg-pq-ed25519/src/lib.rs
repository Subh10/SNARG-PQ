//! Isolated PostgreSQL Ed25519 verifier provider spike.
//!
//! This extension exposes signature verification only. It does not parse
//! caller identity, issue challenges, create transaction bindings, or hold
//! private keys. Canonical payload validation and signature verification are
//! delegated to the shared SNARG-PQ v1 implementation.

use pgrx::prelude::*;
use snarg_pq_core::tenant_assertion_v1;

pgrx::pg_module_magic!();

/// SQL composite returned only after successful Tenant Assertion v1 verification.
/// Unsigned 64-bit protocol values are decimal text so PostgreSQL bigint's
/// signed range cannot silently truncate an otherwise valid v1 claim.
#[derive(PostgresType, serde::Serialize, serde::Deserialize)]
pub struct VerifiedTenantAssertionV1Sql {
    pub tenant_id: String,
    pub subject_id: String,
    pub actor_type: i16,
    pub issuer: String,
    pub audience: String,
    pub key_id: String,
    pub operation_scope: String,
    pub issued_at: String,
    pub expires_at: String,
    pub backend_pid: i32,
    pub transaction_id: String,
    pub nonce: Vec<u8>,
    pub membership_version: String,
    pub decision_id: Vec<u8>,
    pub signed_payload: Vec<u8>,
    pub payload_sha256: Vec<u8>,
}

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

/// Verify and return the typed claims, exact signed bytes, and digest as one
/// SQL composite. Invalid envelopes or signatures return NULL. This function
/// authenticates the assertion only; it does not create a binding or authorize
/// an operation.
#[pg_extern(immutable, strict, parallel_safe)]
fn snarg_pq_verify_tenant_assertion_v1_claims(
    payload: Vec<u8>,
    public_key: Vec<u8>,
    signature: Vec<u8>,
) -> Option<VerifiedTenantAssertionV1Sql> {
    let verified =
        tenant_assertion_v1::verify_and_decode(&payload, &public_key, &signature).ok()?;
    let claims = verified.claims;
    Some(VerifiedTenantAssertionV1Sql {
        tenant_id: claims.tenant_id,
        subject_id: claims.subject_id,
        actor_type: i16::from(claims.actor_type),
        issuer: claims.issuer,
        audience: claims.audience,
        key_id: claims.key_id,
        operation_scope: claims.operation_scope,
        issued_at: claims.issued_at.to_string(),
        expires_at: claims.expires_at.to_string(),
        backend_pid: i32::try_from(claims.backend_pid).ok()?,
        transaction_id: claims.transaction_id.to_string(),
        nonce: claims.nonce.to_vec(),
        membership_version: claims.membership_version.to_string(),
        decision_id: claims.decision_id.to_vec(),
        signed_payload: verified.signed_payload,
        payload_sha256: verified.payload_sha256.to_vec(),
    })
}

#[cfg(any(test, feature = "pg_test"))]
#[pg_schema]
mod tests {
    use pgrx::prelude::*;

    use super::{
        snarg_pq_verify_tenant_assertion_v1,
        snarg_pq_verify_tenant_assertion_v1_claims,
    };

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
    fn returns_typed_claims_and_exact_signed_byte_evidence_after_verification() {
        let (payload, public_key, signature) = vector();
        let verified =
            snarg_pq_verify_tenant_assertion_v1_claims(payload.clone(), public_key, signature)
                .expect("valid signed assertion returns typed claims");

        assert_eq!(verified.tenant_id, "tenant-alpha");
        assert_eq!(verified.subject_id, "user-123");
        assert_eq!(verified.actor_type, 1);
        assert_eq!(verified.issuer, "https://issuer.example");
        assert_eq!(verified.audience, "snarg-pq-postgresql");
        assert_eq!(verified.key_id, "test-key-1");
        assert_eq!(verified.operation_scope, "telemetry.events.read");
        assert_eq!(verified.issued_at, "1700000000");
        assert_eq!(verified.expires_at, "1700000060");
        assert_eq!(verified.backend_pid, 4242);
        assert_eq!(verified.transaction_id, "987654321");
        assert_eq!(verified.nonce.len(), 32);
        assert_eq!(verified.membership_version, "7");
        assert_eq!(verified.decision_id.len(), 16);
        assert_eq!(verified.signed_payload, payload);
        assert_eq!(
            hex::encode(verified.payload_sha256),
            "55abab9bc9e551b3e4a2f73673b7ac89f62fe5d1ffd445a1003ca9c1bda69671"
        );
    }

    #[pg_test]
    fn typed_claims_function_returns_null_for_tampered_payload() {
        let (mut payload, public_key, signature) = vector();
        payload[12] ^= 1;
        assert!(snarg_pq_verify_tenant_assertion_v1_claims(payload, public_key, signature).is_none());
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
}

#[cfg(test)]
pub mod pg_test {
    pub fn setup(_options: Vec<&str>) {}
    pub fn postgresql_conf_options() -> Vec<&'static str> {
        Vec::new()
    }
}
