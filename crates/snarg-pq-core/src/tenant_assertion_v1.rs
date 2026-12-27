//! Proposed v1 binary tenant-assertion encoder and verifier.
//!
//! This module is opt-in and implements only wire-format conformance.
//! It does not authenticate principals, authorize tenant membership, or
//! establish a production signing-key custody model.

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};

use crate::challenge_v1::ChallengeMaterial;

pub const DOMAIN: &[u8; 29] = b"SNARG-PQ/TENANT-ASSERTION/v1\0";
pub const MAX_PAYLOAD_LEN: usize = 939;
pub const SIGNATURE_LEN: usize = 64;
const MAGIC: &[u8; 8] = b"SNARGTID";

#[derive(Eq, PartialEq)]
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
    InvalidChallengeContext,
    InvalidUtf8(&'static str),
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

impl std::fmt::Debug for TenantAssertionV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantAssertionV1")
            .field("tenant_id", &self.tenant_id)
            .field("subject_id", &self.subject_id)
            .field("actor_type", &self.actor_type)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("key_id", &self.key_id)
            .field("operation_scope", &self.operation_scope)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("backend_pid", &self.backend_pid)
            .field("transaction_id", &self.transaction_id)
            .field("nonce", &"[REDACTED]")
            .field("membership_version", &self.membership_version)
            .field("decision_id", &self.decision_id)
            .finish()
    }
}

/// Database-returned execution context for one challenge issuance.
///
/// Construct this only from the protected PostgreSQL issuance function's
/// result on the connection that remains pinned for the whole transaction.
/// The fields are not caller-controlled identity claims.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IssuedChallengeContext {
    pub issued_at: u64,
    pub expires_at: u64,
    pub backend_pid: u32,
    pub transaction_id: u64,
}

impl IssuedChallengeContext {
    /// Convert PostgreSQL timestamps returned as Unix-epoch microseconds into
    /// the integer-second fields required by Tenant Assertion v1.
    ///
    /// The adapter must obtain these values from PostgreSQL without floating
    /// point conversion. Flooring each endpoint is conservative: it never
    /// rounds the signed validity window outward. Validate the exact
    /// microsecond interval before reducing precision.
    pub fn from_unix_micros(
        issued_at_micros: u64,
        expires_at_micros: u64,
        backend_pid: u32,
        transaction_id: u64,
    ) -> Result<Self, AssertionError> {
        const MICROS_PER_SECOND: u64 = 1_000_000;
        const MAX_TTL_MICROS: u64 = 60 * MICROS_PER_SECOND;

        if backend_pid == 0
            || transaction_id == 0
            || expires_at_micros <= issued_at_micros
            || expires_at_micros - issued_at_micros > MAX_TTL_MICROS
        {
            return Err(AssertionError::InvalidChallengeContext);
        }

        let context = Self {
            issued_at: issued_at_micros / MICROS_PER_SECOND,
            expires_at: expires_at_micros / MICROS_PER_SECOND,
            backend_pid,
            transaction_id,
        };
        if context.expires_at <= context.issued_at
            || context.expires_at - context.issued_at > 60
        {
            return Err(AssertionError::InvalidChallengeContext);
        }
        Ok(context)
    }
}

impl TenantAssertionV1 {
    /// Overwrite all transaction-bound assertion fields with the database
    /// issuance result and the exact CSPRNG nonce whose digest was persisted.
    ///
    /// Call only after the challenge row has been inserted in the current
    /// explicit top-level transaction. The broker must sign the encoded result
    /// without accepting caller overrides for these fields.
    pub fn bind_issued_challenge(
        &mut self,
        context: IssuedChallengeContext,
        material: &ChallengeMaterial,
    ) -> Result<(), AssertionError> {
        if context.backend_pid == 0
            || context.transaction_id == 0
            || context.expires_at <= context.issued_at
            || context.expires_at - context.issued_at > 60
        {
            return Err(AssertionError::InvalidChallengeContext);
        }

        self.issued_at = context.issued_at;
        self.expires_at = context.expires_at;
        self.backend_pid = context.backend_pid;
        self.transaction_id = context.transaction_id;
        self.nonce = *material.nonce_bytes();
        Ok(())
    }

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
        let operation_scope = cursor.read_string("operation_scope", 128)?;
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
    TenantAssertionV1::decode(payload)?;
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
    use sha2::{Digest, Sha256};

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
        changed[12] ^= 1;
        assert_eq!(
            verify_detached(&changed, &public_key, &signature),
            Err(AssertionError::InvalidSignature)
        );
    }

    #[test]
    fn assertion_debug_output_redacts_one_time_nonce() {
        let assertion = fixture();
        let rendered = format!("{assertion:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains(&hex::encode(assertion.nonce)));
    }

    #[test]
    fn postgres_timestamp_microseconds_are_floored_without_extending_ttl() {
        let context = IssuedChallengeContext::from_unix_micros(
            1_800_000_000_900_000,
            1_800_000_060_100_000,
            4242,
            9_876_543_210,
        )
        .unwrap();
        assert_eq!(context.issued_at, 1_800_000_000);
        assert_eq!(context.expires_at, 1_800_000_060);

        // Fractional endpoints with an exact 60-second interval remain valid.
        let exact_limit = IssuedChallengeContext::from_unix_micros(
            1_800_000_000_900_000,
            1_800_000_060_900_000,
            4242,
            9_876_543_210,
        )
        .unwrap();
        assert_eq!(exact_limit.expires_at - exact_limit.issued_at, 60);
    }

    #[test]
    fn postgres_timestamp_microseconds_reject_zero_and_overlong_windows() {
        for (issued, expires) in [
            (1_800_000_000_100_000, 1_800_000_000_100_000),
            (1_800_000_000_100_000, 1_800_000_060_100_001),
        ] {
            assert_eq!(
                IssuedChallengeContext::from_unix_micros(issued, expires, 4242, 9_876_543_210),
                Err(AssertionError::InvalidChallengeContext)
            );
        }

        // A fractional interval below 60 seconds may floor to exactly 60
        // integer seconds, but never to more than 60.
        let conservative = IssuedChallengeContext::from_unix_micros(
            1_800_000_000_900_000,
            1_800_000_060_000_000,
            4242,
            9_876_543_210,
        )
        .unwrap();
        assert_eq!(conservative.expires_at - conservative.issued_at, 60);
    }

    #[test]
    fn issued_challenge_binding_overwrites_caller_context() {
        let mut assertion = fixture();
        assertion.issued_at = 1;
        assertion.expires_at = 2;
        assertion.backend_pid = 7;
        assertion.transaction_id = 8;
        assertion.nonce = [0x11; 32];

        let material = ChallengeMaterial::generate().unwrap();
        let context = IssuedChallengeContext {
            issued_at: 1_800_000_000,
            expires_at: 1_800_000_060,
            backend_pid: 4242,
            transaction_id: 9_876_543_210,
        };
        assertion.bind_issued_challenge(context, &material).unwrap();

        assert_eq!(assertion.issued_at, context.issued_at);
        assert_eq!(assertion.expires_at, context.expires_at);
        assert_eq!(assertion.backend_pid, context.backend_pid);
        assert_eq!(assertion.transaction_id, context.transaction_id);
        assert_eq!(assertion.nonce, *material.nonce_bytes());
        assert_eq!(
            hex::encode(Sha256::digest(assertion.nonce)),
            hex::encode(material.digest())
        );
        assert!(TenantAssertionV1::decode(&assertion.encode().unwrap()).is_ok());
    }

    #[test]
    fn issued_challenge_binding_rejects_invalid_database_context() {
        let mut assertion = fixture();
        let material = ChallengeMaterial::generate().unwrap();
        for context in [
            IssuedChallengeContext {
                issued_at: 10,
                expires_at: 10,
                backend_pid: 1,
                transaction_id: 1,
            },
            IssuedChallengeContext {
                issued_at: 10,
                expires_at: 71,
                backend_pid: 1,
                transaction_id: 1,
            },
            IssuedChallengeContext {
                issued_at: 10,
                expires_at: 11,
                backend_pid: 0,
                transaction_id: 1,
            },
            IssuedChallengeContext {
                issued_at: 10,
                expires_at: 11,
                backend_pid: 1,
                transaction_id: 0,
            },
        ] {
            assert_eq!(
                assertion.bind_issued_challenge(context, &material),
                Err(AssertionError::InvalidChallengeContext)
            );
        }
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
            operation_scope: "o".repeat(128),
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
}
