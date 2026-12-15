//! Deterministic input-layout helpers shared by SNARG-PQ fuzz targets.

pub const MAX_AEAD_INPUT: usize = 1_048_576;
pub const NONCE_LEN: usize = 12;
pub const AAD_LENGTH_FIELD_LEN: usize = 2;
pub const MAX_AAD: usize = 4096;
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;

/// Split an AEAD fuzz input into nonce, associated data, and ciphertext.
///
/// Layout: 12-byte nonce || 2-byte little-endian requested AAD length ||
/// AAD || ciphertext. Requested AAD length is clamped to MAX_AAD and to
/// the number of bytes actually present.
pub fn partition_aead_input(data: &[u8]) -> Option<([u8; NONCE_LEN], &[u8], &[u8])> {
    if data.len() > MAX_AEAD_INPUT || data.len() < NONCE_LEN + AAD_LENGTH_FIELD_LEN {
        return None;
    }

    let mut nonce = [0_u8; NONCE_LEN];
    nonce.copy_from_slice(&data[..NONCE_LEN]);

    let requested_aad_len =
        u16::from_le_bytes([data[NONCE_LEN], data[NONCE_LEN + 1]]) as usize;
    let aad_len = requested_aad_len.min(MAX_AAD);
    let payload_start = NONCE_LEN + AAD_LENGTH_FIELD_LEN;
    let split = payload_start.saturating_add(aad_len).min(data.len());

    Some((nonce, &data[payload_start..split], &data[split..]))
}

/// Convert bounded fuzz bytes to the fixed-size ML-KEM-768 ciphertext input.
/// Short inputs are zero-padded; oversized inputs are rejected, never truncated.
pub fn normalize_ml_kem_ciphertext(
    data: &[u8],
) -> Option<[u8; ML_KEM_768_CIPHERTEXT_LEN]> {
    if data.len() > ML_KEM_768_CIPHERTEXT_LEN {
        return None;
    }

    let mut encoded = [0_u8; ML_KEM_768_CIPHERTEXT_LEN];
    encoded[..data.len()].copy_from_slice(data);
    Some(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aead_input(requested_aad_len: u16, actual_aad_len: usize, ciphertext: &[u8]) -> Vec<u8> {
        let mut input = vec![0xA5; NONCE_LEN];
        input.extend_from_slice(&requested_aad_len.to_le_bytes());
        input.extend(std::iter::repeat_n(0xB6, actual_aad_len));
        input.extend_from_slice(ciphertext);
        input
    }

    #[test]
    fn aead_partition_rejects_missing_length_field() {
        assert!(partition_aead_input(&[0; NONCE_LEN + AAD_LENGTH_FIELD_LEN - 1]).is_none());
    }

    #[test]
    fn aead_partition_covers_zero_and_multibyte_aad_lengths() {
        for aad_len in [0, 255, 256, MAX_AAD] {
            let input = aead_input(aad_len as u16, aad_len, &[0xCC, 0xDD]);
            let (nonce, aad, ciphertext) = partition_aead_input(&input).unwrap();
            assert_eq!(nonce, [0xA5; NONCE_LEN]);
            assert_eq!(aad, vec![0xB6; aad_len]);
            assert_eq!(ciphertext, [0xCC, 0xDD]);
        }
    }

    #[test]
    fn aead_partition_clamps_requested_aad_to_maximum() {
        let input = aead_input((MAX_AAD + 1) as u16, MAX_AAD + 8, &[0xEE]);
        let (_, aad, ciphertext) = partition_aead_input(&input).unwrap();
        assert_eq!(aad.len(), MAX_AAD);
        let mut expected_ciphertext = vec![0xB6; 8];
        expected_ciphertext.push(0xEE);
        assert_eq!(ciphertext, expected_ciphertext);
    }

    #[test]
    fn aead_partition_uses_available_bytes_when_aad_is_truncated() {
        let input = aead_input(1024, 7, &[]);
        let (_, aad, ciphertext) = partition_aead_input(&input).unwrap();
        assert_eq!(aad, [0xB6; 7]);
        assert!(ciphertext.is_empty());
    }

    #[test]
    fn aead_partition_rejects_inputs_over_hard_limit() {
        let input = vec![0; MAX_AEAD_INPUT + 1];
        assert!(partition_aead_input(&input).is_none());
    }

    #[test]
    fn decapsulation_normalizer_zero_pads_short_inputs() {
        let encoded = normalize_ml_kem_ciphertext(&[1, 2, 3]).unwrap();
        assert_eq!(&encoded[..3], &[1, 2, 3]);
        assert!(encoded[3..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn decapsulation_normalizer_preserves_exact_size_inputs() {
        let input = vec![0x5A; ML_KEM_768_CIPHERTEXT_LEN];
        let encoded = normalize_ml_kem_ciphertext(&input).unwrap();
        assert_eq!(encoded.as_slice(), input);
    }

    #[test]
    fn decapsulation_normalizer_rejects_oversized_inputs() {
        let input = vec![0; ML_KEM_768_CIPHERTEXT_LEN + 1];
        assert!(normalize_ml_kem_ciphertext(&input).is_none());
    }
}
