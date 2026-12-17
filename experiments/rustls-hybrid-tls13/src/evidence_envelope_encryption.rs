//! Authenticated tenant-bound envelope encryption primitives for evidence payloads.
//!
//! Provider implementations must wrap/unwrap DEKs with an external KMS. This
//! module never persists raw DEKs or provider credentials.
use aes_gcm::{Aes256Gcm, Nonce, aead::{Aead, KeyInit, Payload}};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceAad {
    pub tenant_id: String,
    pub result_id: Uuid,
    pub run_id: Uuid,
    pub grant_id: Uuid,
    pub resource_path: String,
    pub key_id: Uuid,
    pub key_version: u32,
}

impl EvidenceAad {
    pub(crate) fn encode(&self) -> Result<Vec<u8>, String> {
        if self.tenant_id.is_empty() || self.resource_path.is_empty() || self.key_version == 0 {
            return Err("evidence encryption context is incomplete".into());
        }
        let mut out = b"SNARG-PQ-EVIDENCE-ENVELOPE-v1\0".to_vec();
        for part in [
            self.tenant_id.as_bytes(),
            self.result_id.as_bytes(),
            self.run_id.as_bytes(),
            self.grant_id.as_bytes(),
            self.resource_path.as_bytes(),
            self.key_id.as_bytes(),
            &self.key_version.to_be_bytes(),
        ] {
            let len = u32::try_from(part.len()).map_err(|_| "AAD field too large")?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(part);
        }
        Ok(out)
    }
}

/// External KMS boundary. Production implementations must authenticate the
/// tenant/key/version binding and must not log or retain plaintext DEKs.
pub trait EvidenceDekProvider {
    fn wrap_dek(&self, aad: &EvidenceAad, plaintext_dek: &[u8; 32]) -> Result<Vec<u8>, String>;
    fn unwrap_dek(&self, aad: &EvidenceAad, wrapped_dek: &[u8]) -> Result<[u8; 32], String>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedEvidence {
    pub algorithm: &'static str,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub key_id: Uuid,
    pub key_version: u32,
}

pub fn encrypt_evidence(
    provider: &impl EvidenceDekProvider,
    aad: &EvidenceAad,
    plaintext: &[u8],
) -> Result<EncryptedEvidence, String> {
    if plaintext.len() > 262_144 { return Err("evidence plaintext exceeds 256 KiB".into()); }
    let aad_bytes = aad.encode()?;
    let mut dek = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *dek).map_err(|_| "cryptographic random generation failed")?;
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|_| "cryptographic nonce generation failed")?;
    let cipher = Aes256Gcm::new_from_slice(&dek[..]).map_err(|_| "invalid AES-256 key")?;
    let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: &aad_bytes })
        .map_err(|_| "evidence encryption failed")?;
    let wrapped_dek = provider.wrap_dek(aad, &dek)?;
    if wrapped_dek.is_empty() || wrapped_dek.len() > 8192 {
        return Err("KMS-wrapped evidence DEK is empty or exceeds 8 KiB".into());
    }
    Ok(EncryptedEvidence { algorithm: "AES-256-GCM+KMS-WRAP-v1", nonce, ciphertext, wrapped_dek,
        key_id: aad.key_id, key_version: aad.key_version })
}

pub fn decrypt_evidence(
    provider: &impl EvidenceDekProvider,
    aad: &EvidenceAad,
    encrypted: &EncryptedEvidence,
) -> Result<Vec<u8>, String> {
    if encrypted.algorithm != "AES-256-GCM+KMS-WRAP-v1"
        || encrypted.key_id != aad.key_id || encrypted.key_version != aad.key_version {
        return Err("evidence encryption key metadata mismatch".into());
    }
    let aad_bytes = aad.encode()?;
    let mut dek = Zeroizing::new(provider.unwrap_dek(aad, &encrypted.wrapped_dek)?);
    let cipher = Aes256Gcm::new_from_slice(&dek[..]).map_err(|_| "invalid AES-256 key")?;
    let result = cipher.decrypt(Nonce::from_slice(&encrypted.nonce),
        Payload { msg: &encrypted.ciphertext, aad: &aad_bytes })
        .map_err(|_| "evidence authentication failed");
    result.map_err(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test-only provider. Production must use a real KMS-backed implementation.
    struct TestProvider;
    impl EvidenceDekProvider for TestProvider {
        fn wrap_dek(&self, _: &EvidenceAad, dek: &[u8; 32]) -> Result<Vec<u8>, String> { Ok(dek.to_vec()) }
        fn unwrap_dek(&self, _: &EvidenceAad, wrapped: &[u8]) -> Result<[u8; 32], String> {
            wrapped.try_into().map_err(|_| "invalid test wrapped key".into())
        }
    }
    fn context() -> EvidenceAad {
        EvidenceAad { tenant_id:"tenant-a".into(), result_id:Uuid::from_u128(1), run_id:Uuid::from_u128(2),
            grant_id:Uuid::from_u128(3), resource_path:"artifact:123/evidence.txt".into(),
            key_id:Uuid::from_u128(4), key_version:1 }
    }
    #[test]
    fn encrypts_and_authenticates_context_and_ciphertext() {
        let provider=TestProvider; let aad=context(); let secret=b"sanitized evidence";
        let encrypted=encrypt_evidence(&provider,&aad,secret).unwrap();
        assert!(!encrypted.ciphertext.windows(secret.len()).any(|w| w==secret));
        assert_eq!(decrypt_evidence(&provider,&aad,&encrypted).unwrap(),secret);
        let mut wrong_tenant=aad.clone(); wrong_tenant.tenant_id="tenant-b".into();
        assert!(decrypt_evidence(&provider,&wrong_tenant,&encrypted).is_err());
        let mut wrong_resource=aad.clone(); wrong_resource.resource_path="artifact:1234/evidence.txt".into();
        assert!(decrypt_evidence(&provider,&wrong_resource,&encrypted).is_err());
        let mut tampered=encrypted.clone(); tampered.ciphertext[0]^=1;
        assert!(decrypt_evidence(&provider,&aad,&tampered).is_err());
        let mut wrong_version=aad.clone(); wrong_version.key_version=2;
        assert!(decrypt_evidence(&provider,&wrong_version,&encrypted).is_err());
    }
    #[test]
    fn rejects_oversized_plaintext_and_incomplete_context() {
        let provider=TestProvider; let aad=context();
        assert!(encrypt_evidence(&provider,&aad,&vec![0u8;262_145]).is_err());
        let mut invalid=aad; invalid.tenant_id.clear();
        assert!(encrypt_evidence(&provider,&invalid,b"x").is_err());
    }
}
