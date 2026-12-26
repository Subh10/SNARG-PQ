//! Proposed v1 binary tenant-assertion encoder and verifier.
//!
//! This module is opt-in and implements only wire-format conformance.
//! It does not authenticate principals, authorize tenant membership, or
//! establish a production signing-key custody model.

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use sha2::{Digest, Sha256};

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

/// Claims returned only after the exact signed payload has been verified.
/// `signed_payload` preserves the original bytes; consumers must not re-encode
/// claims when computing evidence digests or making byte-canonicality decisions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedTenantAssertionV1 {
    pub claims: TenantAssertionV1,
    pub signed_payload: Vec<u8>,
    pub payload_sha256: [u8; 32],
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
    InvalidUtf8(&'static str),
    InvalidKeyId,
    InvalidOperationScope,
    TrailingBytes,
}

struct PayloadCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> PayloadCursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], AssertionError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(AssertionError::Truncated)?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or(AssertionError::Truncated)?;
        self.offset = end;
        Ok(value)
    }

    fn read_u8(&mut self) -> Result<u8, AssertionError> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, AssertionError> {
        Ok(u16::from_be_bytes(self.read_array::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, AssertionError> {
        Ok(u32::from_be_bytes(self.read_array::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, AssertionError> {
        Ok(u64::from_be_bytes(self.read_array::<8>()?))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], AssertionError> {
        self.take(N)?
            .try_into()
            .map_err(|_| AssertionError::Truncated)
    }

    fn read_string(&mut self, field: &'static str, max: usize) -> Result<String, AssertionError> {
        let len = usize::from(self.read_u16()?);
        if len == 0 || len > max {
            return Err(AssertionError::InvalidString(field));
        }
        let bytes = self.take(len)?;
        if bytes.contains(&0) {
            return Err(AssertionError::InvalidString(field));
        }
        String::from_utf8(bytes.to_vec()).map_err(|_| AssertionError::InvalidUtf8(field))
    }
}

/// key_id: [A-Za-z0-9][A-Za-z0-9._:-]{0,63}; ASCII and case-sensitive.
fn validate_key_id(value: &str) -> Result<(), AssertionError> {
    let bytes = value.as_bytes();
    let is_alphanumeric = |b: u8| b.is_ascii_alphanumeric();
    if bytes.is_empty()
        || bytes.len() > 64
        || !is_alphanumeric(bytes[0])
        || !bytes[1..]
            .iter()
            .all(|b| is_alphanumeric(*b) || matches!(*b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(AssertionError::InvalidKeyId);
    }
    Ok(())
}

/// Lowercase ASCII dotted segments; each starts with a letter, permits
/// lowercase letters/digits/underscores thereafter, and requires >= 2 segments.
fn validate_operation_scope(value: &str) -> Result<(), AssertionError> {
    let mut segments = value.split('.');
    let valid_segment = |segment: &str| {
        let bytes = segment.as_bytes();
        !bytes.is_empty()
            && bytes[0].is_ascii_lowercase()
            && bytes[1..]
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    };
    let first = segments
        .next()
        .ok_or(AssertionError::InvalidOperationScope)?;
    if !valid_segment(first) {
        return Err(AssertionError::InvalidOperationScope);
    }
    let mut count = 1usize;
    for segment in segments {
        if !valid_segment(segment) {
            return Err(AssertionError::InvalidOperationScope);
        }
        count += 1;
    }
    if count < 2 {
        return Err(AssertionError::InvalidOperationScope);
    }
    Ok(())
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
    /// Decode the complete fixed-order v1 payload. Rejects malformed strings,
    /// invalid field values, truncation, and any trailing bytes.
    pub fn decode(payload: &[u8]) -> Result<Self, AssertionError> {
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(AssertionError::PayloadTooLarge);
        }
        let mut cursor = PayloadCursor {
            bytes: payload,
            offset: 0,
        };
        if cursor.take(8)? != MAGIC {
            return Err(AssertionError::InvalidMagic);
        }
        if cursor.read_u8()? != 1 || cursor.read_u8()? != 1 {
            return Err(AssertionError::UnsupportedVersionOrAlgorithm);
        }

        let tenant_id = cursor.read_string("tenant_id", 128)?;
        let subject_id = cursor.read_string("subject_id", 256)?;
        let actor_type = cursor.read_u8()?;
        if !(1..=3).contains(&actor_type) {
            return Err(AssertionError::InvalidActorType);
        }
        let issuer = cursor.read_string("issuer", 128)?;
        let audience = cursor.read_string("audience", 128)?;
        let key_id = cursor.read_string("key_id", 64)?;
        validate_key_id(&key_id)?;
        let operation_scope = cursor.read_string("operation_scope", 128)?;
        validate_operation_scope(&operation_scope)?;
        let issued_at = cursor.read_u64()?;
        let expires_at = cursor.read_u64()?;
        if expires_at <= issued_at || expires_at - issued_at > 60 {
            return Err(AssertionError::InvalidLifetime);
        }
        let backend_pid = cursor.read_u32()?;
        let transaction_id = cursor.read_u64()?;
        let nonce = cursor.read_array::<32>()?;
        let membership_version = cursor.read_u64()?;
        let decision_id = cursor.read_array::<16>()?;

        if cursor.offset != payload.len() {
            return Err(AssertionError::TrailingBytes);
        }

        Ok(Self {
            tenant_id,
            subject_id,
            actor_type,
            issuer,
            audience,
            key_id,
            operation_scope,
            issued_at,
            expires_at,
            backend_pid,
            transaction_id,
            nonce,
            membership_version,
            decision_id,
        })
    }

    /// Encode the fixed-order v1 payload. No normalization or re-encoding occurs
    /// after this byte sequence is produced; these exact bytes are signed.
    pub fn encode(&self) -> Result<Vec<u8>, AssertionError> {
        if !(1..=3).contains(&self.actor_type) {
            return Err(AssertionError::InvalidActorType);
        }
        if self.expires_at <= self.issued_at || self.expires_at - self.issued_at > 60 {
            return Err(AssertionError::InvalidLifetime);
        }

        validate_key_id(&self.key_id)?;
        validate_operation_scope(&self.operation_scope)?;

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
fn verify_signature_bytes(
    payload: &[u8],
    public_key: &[u8],
    signature: &[u8],
) -> Result<(), AssertionError> {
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

/// Verify and decode one assertion through the shared protocol implementation.
///
/// The returned claims are trustworthy only because this function verifies
/// the detached signature over the original payload bytes. The original bytes
/// and their SHA-256 digest are returned together so callers cannot accidentally
/// substitute a re-encoded representation for signed-byte evidence.
pub fn verify_and_decode(
    payload: &[u8],
    public_key: &[u8],
    signature: &[u8],
) -> Result<VerifiedTenantAssertionV1, AssertionError> {
    let claims = TenantAssertionV1::decode(payload)?;
    verify_signature_bytes(payload, public_key, signature)?;
    let payload_sha256: [u8; 32] = Sha256::digest(payload).into();
    Ok(VerifiedTenantAssertionV1 {
        claims,
        signed_payload: payload.to_vec(),
        payload_sha256,
    })
}

/// Verify a detached Ed25519 signature and validate the complete v1 envelope.
pub fn verify_detached(
    payload: &[u8],
    public_key: &[u8],
    signature: &[u8],
) -> Result<(), AssertionError> {
    TenantAssertionV1::decode(payload)?;
    verify_signature_bytes(payload, public_key, signature)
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
        assert_eq!(value.encode(), Err(AssertionError::InvalidKeyId));
    }

    #[test]
    fn enforces_candidate_key_id_ascii_grammar() {
        for invalid in ["", "-bad", "_bad", ".bad", "café", "bad/key", "bad key"] {
            let mut value = fixture();
            value.key_id = invalid.into();
            assert_eq!(
                value.encode(),
                Err(AssertionError::InvalidKeyId),
                "{invalid}"
            );
        }
        for valid in ["a", "A0", "test-key-1", "Key.A_1:beta"] {
            let mut value = fixture();
            value.key_id = valid.into();
            assert!(value.encode().is_ok(), "{valid}");
        }
        let mut too_long = fixture();
        too_long.key_id = format!("a{}", "b".repeat(64));
        assert_eq!(too_long.encode(), Err(AssertionError::InvalidKeyId));
    }

    #[test]
    fn enforces_migration_aligned_operation_scope_grammar() {
        for invalid in [
            "",
            "single",
            ".leading",
            "trailing.",
            "double..dot",
            "Upper.case",
            "bad-segment.name",
            "bad segment.name",
            "é.name",
            "1start.name",
        ] {
            let mut value = fixture();
            value.operation_scope = invalid.into();
            assert_eq!(
                value.encode(),
                Err(AssertionError::InvalidOperationScope),
                "{invalid}"
            );
        }
        for valid in [
            "telemetry.events.read",
            "tenant_admin.membership_revoke",
            "a.b",
            "a1_b.c2_d",
        ] {
            let mut value = fixture();
            value.operation_scope = valid.into();
            assert!(value.encode().is_ok(), "{valid}");
        }
    }

    #[test]
    fn decoder_rejects_invalid_key_id_and_operation_scope_bytes() {
        let mut invalid_key = fixture().encode().unwrap();
        // key_id begins after the length-prefixed tenant, subject, issuer and audience fields.
        let key_len_offset = 10 + (2 + 12) + (2 + 8) + 1 + (2 + 22) + (2 + 19);
        invalid_key[key_len_offset + 2] = b'!';
        assert_eq!(
            TenantAssertionV1::decode(&invalid_key),
            Err(AssertionError::InvalidKeyId)
        );

        let mut invalid_scope = fixture().encode().unwrap();
        let scope_len_offset = key_len_offset + (2 + 10);
        invalid_scope[scope_len_offset + 2] = b'U';
        assert_eq!(
            TenantAssertionV1::decode(&invalid_scope),
            Err(AssertionError::InvalidOperationScope)
        );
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
        changed[12] ^= 1;
        assert_eq!(
            verify_detached(&changed, &public_key, &signature),
            Err(AssertionError::InvalidSignature)
        );
    }

    #[test]
    fn decodes_exact_vector_and_round_trips() {
        let payload = hex::decode(PAYLOAD_HEX).unwrap();
        let decoded = TenantAssertionV1::decode(&payload).unwrap();
        assert_eq!(decoded, fixture());
        assert_eq!(decoded.encode().unwrap(), payload);
    }

    #[test]
    fn decoder_rejects_invalid_magic_version_and_algorithm() {
        let payload = fixture().encode().unwrap();

        let mut invalid_magic = payload.clone();
        invalid_magic[0] ^= 1;
        assert_eq!(
            TenantAssertionV1::decode(&invalid_magic),
            Err(AssertionError::InvalidMagic)
        );

        let mut unsupported_version = payload.clone();
        unsupported_version[8] = 2;
        assert_eq!(
            TenantAssertionV1::decode(&unsupported_version),
            Err(AssertionError::UnsupportedVersionOrAlgorithm)
        );

        let mut unsupported_algorithm = payload;
        unsupported_algorithm[9] = 2;
        assert_eq!(
            TenantAssertionV1::decode(&unsupported_algorithm),
            Err(AssertionError::UnsupportedVersionOrAlgorithm)
        );
    }

    #[test]
    fn parser_rejects_truncation_trailing_bytes_and_invalid_utf8() {
        let payload = hex::decode(PAYLOAD_HEX).unwrap();
        assert_eq!(
            TenantAssertionV1::decode(&payload[..payload.len() - 1]),
            Err(AssertionError::Truncated)
        );
        let mut trailing = payload.clone();
        trailing.push(0);
        assert_eq!(
            TenantAssertionV1::decode(&trailing),
            Err(AssertionError::TrailingBytes)
        );
        let mut invalid_utf8 = payload;
        invalid_utf8[37] = 0xff;
        assert_eq!(
            TenantAssertionV1::decode(&invalid_utf8),
            Err(AssertionError::InvalidUtf8("issuer"))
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
            Err(AssertionError::TrailingBytes)
        );
    }

    #[test]
    fn decoder_rejects_invalid_actor_type_and_lifetime_boundaries() {
        let payload = fixture().encode().unwrap();
        let mut invalid_actor = payload.clone();
        invalid_actor[34] = 0;
        assert_eq!(
            TenantAssertionV1::decode(&invalid_actor),
            Err(AssertionError::InvalidActorType)
        );
        invalid_actor[34] = 4;
        assert_eq!(
            TenantAssertionV1::decode(&invalid_actor),
            Err(AssertionError::InvalidActorType)
        );

        // The fixed fields follow the six length-prefixed strings and actor byte.
        let issued_at_offset =
            10 + (2 + 12) + (2 + 8) + 1 + (2 + 22) + (2 + 19) + (2 + 10) + (2 + 21);
        let mut zero_lifetime = payload.clone();
        zero_lifetime[issued_at_offset + 8..issued_at_offset + 16]
            .copy_from_slice(&1_700_000_000u64.to_be_bytes());
        assert_eq!(
            TenantAssertionV1::decode(&zero_lifetime),
            Err(AssertionError::InvalidLifetime)
        );

        let mut overlong_lifetime = payload;
        overlong_lifetime[issued_at_offset + 8..issued_at_offset + 16]
            .copy_from_slice(&1_700_000_061u64.to_be_bytes());
        assert_eq!(
            TenantAssertionV1::decode(&overlong_lifetime),
            Err(AssertionError::InvalidLifetime)
        );
    }

    #[test]
    fn decoder_rejects_zero_oversized_and_nul_string_encodings() {
        let payload = fixture().encode().unwrap();

        let mut zero_length = payload.clone();
        zero_length[10..12].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            TenantAssertionV1::decode(&zero_length),
            Err(AssertionError::InvalidString("tenant_id"))
        );

        let mut oversized_length = payload.clone();
        oversized_length[10..12].copy_from_slice(&129u16.to_be_bytes());
        assert_eq!(
            TenantAssertionV1::decode(&oversized_length),
            Err(AssertionError::InvalidString("tenant_id"))
        );

        let mut nul_string = payload;
        nul_string[12] = 0;
        assert_eq!(
            TenantAssertionV1::decode(&nul_string),
            Err(AssertionError::InvalidString("tenant_id"))
        );
    }

    #[test]
    fn decoder_rejects_zero_and_over_limit_lengths_for_every_string_field() {
        let payload = fixture().encode().unwrap();
        let offsets = [10usize, 24, 35, 59, 80, 92];
        let limits = [128u16, 256, 128, 128, 64, 128];
        let fields = [
            "tenant_id",
            "subject_id",
            "issuer",
            "audience",
            "key_id",
            "operation_scope",
        ];

        for ((offset, limit), field) in offsets.into_iter().zip(limits).zip(fields) {
            let mut zero_length = payload.clone();
            zero_length[offset..offset + 2].copy_from_slice(&0u16.to_be_bytes());
            assert_eq!(
                TenantAssertionV1::decode(&zero_length),
                Err(AssertionError::InvalidString(field)),
                "accepted zero-length {field}"
            );

            let mut oversized_length = payload.clone();
            oversized_length[offset..offset + 2].copy_from_slice(&(limit + 1).to_be_bytes());
            assert_eq!(
                TenantAssertionV1::decode(&oversized_length),
                Err(AssertionError::InvalidString(field)),
                "accepted over-limit {field}"
            );

            let mut nul_string = payload.clone();
            nul_string[offset + 2] = 0;
            assert_eq!(
                TenantAssertionV1::decode(&nul_string),
                Err(AssertionError::InvalidString(field)),
                "accepted embedded NUL in {field}"
            );

            let mut invalid_utf8 = payload.clone();
            invalid_utf8[offset + 2] = 0xff;
            assert_eq!(
                TenantAssertionV1::decode(&invalid_utf8),
                Err(AssertionError::InvalidUtf8(field)),
                "accepted invalid UTF-8 in {field}"
            );
        }
    }

    #[test]
    fn maximum_field_lengths_encode_and_decode_at_payload_limit() {
        let value = TenantAssertionV1 {
            tenant_id: "t".repeat(128),
            subject_id: "s".repeat(256),
            actor_type: 3,
            issuer: "i".repeat(128),
            audience: "a".repeat(128),
            key_id: "k".repeat(64),
            operation_scope: format!("a.{}", "o".repeat(126)),
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_060,
            backend_pid: u32::MAX,
            transaction_id: u64::MAX,
            nonce: [0xa5; 32],
            membership_version: u64::MAX,
            decision_id: [0x5a; 16],
        };
        let payload = value.encode().unwrap();
        assert_eq!(payload.len(), MAX_PAYLOAD_LEN);
        assert_eq!(TenantAssertionV1::decode(&payload).unwrap(), value);
        assert_eq!(
            TenantAssertionV1::decode(&[payload.as_slice(), &[0]].concat()),
            Err(AssertionError::PayloadTooLarge)
        );
    }

    #[test]
    fn decoder_rejects_every_proper_prefix_of_valid_payload() {
        let payload = fixture().encode().unwrap();
        for end in 0..payload.len() {
            assert!(
                TenantAssertionV1::decode(&payload[..end]).is_err(),
                "accepted prefix ending at byte {end}"
            );
        }
    }
    #[test]
    fn verified_result_preserves_claims_exact_bytes_and_sha256_evidence() {
        let payload = hex::decode(PAYLOAD_HEX).unwrap();
        let public_key = hex::decode(PUBLIC_KEY_HEX).unwrap();
        let signature = hex::decode(SIGNATURE_HEX).unwrap();

        let verified = verify_and_decode(&payload, &public_key, &signature).unwrap();
        assert_eq!(verified.claims, fixture());
        assert_eq!(verified.signed_payload, payload);
        assert_eq!(
            verified.payload_sha256,
            <[u8; 32]>::from(Sha256::digest(&verified.signed_payload))
        );
    }

    #[test]
    fn verified_result_is_not_returned_for_tampered_or_invalid_signatures() {
        let mut payload = hex::decode(PAYLOAD_HEX).unwrap();
        let public_key = hex::decode(PUBLIC_KEY_HEX).unwrap();
        let signature = hex::decode(SIGNATURE_HEX).unwrap();
        payload[12] ^= 1;
        assert_eq!(
            verify_and_decode(&payload, &public_key, &signature),
            Err(AssertionError::InvalidSignature)
        );
    }
}
