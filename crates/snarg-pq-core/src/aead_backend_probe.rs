//! Private, test-only probe for the pinned AES-256-GCM-SIV backend.
//!
//! This is not the AEGIS-PQ AEAD API. It verifies dependency compatibility,
//! basic RFC 8452 backend operation, and AES key-schedule zeroization traits.

#[cfg(test)]
mod tests {
    use aes_gcm_siv::{
        Aes256GcmSiv, Nonce,
        aead::{Aead, Generate, KeyInit},
    };
    use zeroize::ZeroizeOnDrop;

    #[test]
    fn pinned_backend_seals_and_opens() {
        let key_bytes = [0x42_u8; 32];
        let cipher = Aes256GcmSiv::new_from_slice(&key_bytes).expect("AES-256-GCM-SIV key length");
        let nonce = Nonce::generate();
        let plaintext = b"AEGIS-PQ backend probe";
        let aad = b"AEGIS-PQ/backend-probe/v1";

        let ciphertext = cipher
            .encrypt(
                &nonce,
                aes_gcm_siv::aead::Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("seal");
        let opened = cipher
            .decrypt(
                &nonce,
                aes_gcm_siv::aead::Payload {
                    msg: &ciphertext,
                    aad,
                },
            )
            .expect("open");

        assert_eq!(opened, plaintext);
    }

    #[test]
    fn matches_rfc8452_aes256_gcm_siv_empty_message_vector() {
        let mut key_bytes = [0_u8; 32];
        key_bytes[0] = 0x01;
        let cipher = Aes256GcmSiv::new_from_slice(&key_bytes).expect("AES-256-GCM-SIV key length");
        let nonce: Nonce = [
            0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]
        .into();

        let actual = cipher
            .encrypt(&nonce, aes_gcm_siv::aead::Payload { msg: b"", aad: b"" })
            .expect("RFC 8452 vector encryption");
        let expected = [
            0x07, 0xf5, 0xf4, 0x16, 0x9b, 0xbf, 0x55, 0xa8, 0x40, 0x0c, 0xd4, 0x7e, 0xa6, 0xfd,
            0x40, 0x0f,
        ];

        assert_eq!(actual, expected);
        let opened = cipher
            .decrypt(
                &nonce,
                aes_gcm_siv::aead::Payload {
                    msg: &expected,
                    aad: b"",
                },
            )
            .expect("RFC 8452 vector decryption");
        assert!(opened.is_empty());
    }
    #[test]
    fn authentication_failure_does_not_return_plaintext() {
        let key_bytes = [0x24_u8; 32];
        let cipher = Aes256GcmSiv::new_from_slice(&key_bytes).expect("AES-256-GCM-SIV key length");
        let nonce = Nonce::generate();
        let mut ciphertext = cipher
            .encrypt(&nonce, b"authenticated message".as_ref())
            .expect("seal");
        ciphertext[0] ^= 0x01;

        assert!(cipher.decrypt(&nonce, ciphertext.as_ref()).is_err());
    }

    #[test]
    fn pinned_aes_backend_exposes_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<aes::Aes256>();
    }
}
