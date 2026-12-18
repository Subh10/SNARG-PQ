//! Proposed v1 binary tenant-assertion encoder and verifier.
//!
//! This module is opt-in and implements only wire-format conformance.
//! It does not authenticate principals, authorize tenant membership, or
//! establish a production signing-key custody model.

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};

pub const DOMAIN: &[u8; 29] = b"SNARG-PQ/TENANT-ASSERTION/v1\0";
pub const MAX_PAYLOAD_LEN: usize = 939;
pub const SIGNATURE_LEN: usize = 64;
const MAGIC: &[u8; 8] = b"SNARGTID";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantAssertionV1 {
    pub tenant_id: String,
    pub subject_id: String,
    pub actor_type: u8,
    pub issuer: String,
    pub audience: String,
    pub key_id: String,
    pub operation_scope: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub backend_pid: u32,
    pub transaction_id: u64,
    pub nonce: [u8; 32],
    pub membership_version: u64,
    pub decision_id: [u8; 16],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AssertionError {
    InvalidString(&'static str),
    InvalidActorType,
    InvalidLifetime,
    PayloadTooLarge,
    Truncated,
    InvalidMagic,
    UnsupportedVersionOrAlgorithm,
    InvalidSignatureLength,
    InvalidPublicKeyLength,
    InvalidSignature,
}

fn put_string(
    out: &mut Vec<u8>,
    value: &str,
    field: &'static str,
    max: usize,
) -> Result<(), AssertionError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > max || bytes.contains(&0) {
        return Err(AssertionError::InvalidString(field));
    }
    let len = u16::try_from(bytes.len()).map_err(|_| AssertionError::InvalidString(field))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

impl TenantAssertionV1 {
    /// Encode the fixed-order v1 payload. No normalization or re-encoding occurs
    /// after this byte sequence is produced; these exact bytes are signed.
    pub fn encode(&self) -> Result<Vec<u8>, AssertionError> {
        if !(1..=3).contains(&self.actor_type) {
            return Err(AssertionError::InvalidActorType);
        }
        if self.expires_at <= self.issued_at || self.expires_at - self.issued_at > 60 {
            return Err(AssertionError::InvalidLifetime);
        }

        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(MAGIC);
        out.push(1);
        out.push(1);
        put_string(&mut out, &self.tenant_id, "tenant_id", 128)?;
        put_string(&mut out, &self.subject_id, "subject_id", 256)?;
        out.push(self.actor_type);
        put_string(&mut out, &self.issuer, "issuer", 128)?;
        put_string(&mut out, &self.audience, "audience", 128)?;
        put_string(&mut out, &self.key_id, "key_id", 64)?;
        put_string(&mut out, &self.operation_scope, "operation_scope", 128)?;
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&self.backend_pid.to_be_bytes());
        out.extend_from_slice(&self.transaction_id.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.membership_version.to_be_bytes());
        out.extend_from_slice(&self.decision_id);

        if out.len() > MAX_PAYLOAD_LEN {
            return Err(AssertionError::PayloadTooLarge);
        }
        Ok(out)
    }
}

/// Verify a detached Ed25519 signature over DOMAIN || the exact payload bytes.
pub fn verify_detached(
    payload: &[u8],
    public_key: &[u8],
    signature: &[u8],
) -> Result<(), AssertionError> {
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(AssertionError::PayloadTooLarge);
    }
    if payload.len() < 10 {
        return Err(AssertionError::Truncated);
    }
    if &payload[..8] != MAGIC {
        return Err(AssertionError::InvalidMagic);
    }
    if payload[8] != 1 || payload[9] != 1 {
        return Err(AssertionError::UnsupportedVersionOrAlgorithm);
    }
    if public_key.len() != 32 {
        return Err(AssertionError::InvalidPublicKeyLength);
    }
    if signature.len() != SIGNATURE_LEN {
        return Err(AssertionError::InvalidSignatureLength);
    }
    let mut message = Vec::with_capacity(DOMAIN.len() + payload.len());
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(payload);
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(&message, signature)
        .map_err(|_| AssertionError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAYLOAD_HEX: &str = "534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f";
    const PUBLIC_KEY_HEX: &str = "ebc198b8b8bfae7723278c3b31629f29de72829797ccc8c2ccce6d9436a4cff2";
    const SIGNATURE_HEX: &str = "d0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01";

    fn fixture() -> TenantAssertionV1 {
        TenantAssertionV1 {
            tenant_id: "tenant-alpha".into(),
            subject_id: "user-123".into(),
            actor_type: 1,
            issuer: "https://issuer.example".into(),
            audience: "snarg-pq-postgresql".into(),
            key_id: "test-key-1".into(),
            operation_scope: "telemetry.events.read".into(),
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_060,
            backend_pid: 4242,
            transaction_id: 987_654_321,
            nonce: [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                0xcc, 0xdd, 0xee, 0xff,
            ],
            membership_version: 7,
            decision_id: [
                0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed,
                0xfe, 0x0f,
            ],
        }
    }

    #[test]
    fn encodes_exact_documented_vector_and_verifies_signature() {
        let payload = fixture().encode().unwrap();
        assert_eq!(hex::encode(&payload), PAYLOAD_HEX);
        assert_eq!(payload.len(), 199);
        assert_eq!(DOMAIN.len(), 29);
        let public_key = hex::decode(PUBLIC_KEY_HEX).unwrap();
        let signature = hex::decode(SIGNATURE_HEX).unwrap();
        verify_detached(&payload, &public_key, &signature).unwrap();
    }

    #[test]
    fn rejects_invalid_actor_and_lifetime() {
        let mut value = fixture();
        value.actor_type = 4;
        assert_eq!(value.encode(), Err(AssertionError::InvalidActorType));
        let mut value = fixture();
        value.expires_at = value.issued_at + 61;
        assert_eq!(value.encode(), Err(AssertionError::InvalidLifetime));
    }

    #[test]
    fn rejects_empty_oversized_and_nul_containing_strings() {
        let mut value = fixture();
        value.tenant_id.clear();
        assert_eq!(
            value.encode(),
            Err(AssertionError::InvalidString("tenant_id"))
        );
        let mut value = fixture();
        value.tenant_id = "x".repeat(129);
        assert_eq!(
            value.encode(),
            Err(AssertionError::InvalidString("tenant_id"))
        );
        let mut value = fixture();
        value.key_id = "bad\0key".into();
        assert_eq!(value.encode(), Err(AssertionError::InvalidString("key_id")));
    }

    #[test]
    fn rejects_truncated_oversized_and_tampered_signed_bytes() {
        let payload = hex::decode(PAYLOAD_HEX).unwrap();
        let public_key = hex::decode(PUBLIC_KEY_HEX).unwrap();
        let signature = hex::decode(SIGNATURE_HEX).unwrap();
        assert_eq!(
            verify_detached(&payload[..9], &public_key, &signature),
            Err(AssertionError::Truncated)
        );
        assert_eq!(
            verify_detached(&vec![0; MAX_PAYLOAD_LEN + 1], &public_key, &signature),
            Err(AssertionError::PayloadTooLarge)
        );
        let mut changed = payload;
        changed[10] ^= 1;
        assert_eq!(
            verify_detached(&changed, &public_key, &signature),
            Err(AssertionError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_trailing_byte_under_original_signature() {
        let mut payload = hex::decode(PAYLOAD_HEX).unwrap();
        payload.push(0);
        let public_key = hex::decode(PUBLIC_KEY_HEX).unwrap();
        let signature = hex::decode(SIGNATURE_HEX).unwrap();
        assert_eq!(
            verify_detached(&payload, &public_key, &signature),
            Err(AssertionError::InvalidSignature)
        );
    }
}
