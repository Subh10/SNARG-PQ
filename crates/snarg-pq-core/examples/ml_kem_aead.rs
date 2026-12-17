//! End-to-end-in-one-process example of the current opt-in primitive APIs.
//!
//! Run with:
//! cargo run -p aegis-pq-core --example ml_kem_aead --features ml-kem-aead
//!
//! This demonstrates API composition only. It is not a network protocol and
//! does not authenticate the recipient public key or provide replay protection.

use aegis_pq_core::{
    ml_kem::{decapsulate, encapsulate, generate_keypair},
    ml_kem_aead::{open, seal},
    ml_kem_kdf::derive_key,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // In a real deployment, the recipient public key must arrive through an
    // authenticated key-distribution mechanism. This example generates it
    // locally solely to demonstrate the primitive API composition.
    let (recipient_private_key, recipient_public_key) = generate_keypair();

    // Sender: encapsulate to the recipient's public key.
    let (kem_ciphertext, sender_shared_secret) = encapsulate(&recipient_public_key);

    // Both endpoints must agree on the protocol-defined salt and context.
    // These values are public context, not secret key material.
    let protocol_salt = b"example deployment salt";
    let key_context = b"example-api/v1/request";
    let authenticated_metadata = b"POST /v1/example";

    let sender_key = derive_key(&sender_shared_secret, protocol_salt, key_context)?;

    let application_payload = b"example application payload";
    let sealed = seal(&sender_key, authenticated_metadata, application_payload)?;

    // Transport would carry kem_ciphertext, sealed.nonce(), and
    // sealed.ciphertext() in an application-defined, bounded encoding.
    // No such wire format is defined by this crate.

    // Receiver: decapsulate the KEM ciphertext, then derive the same key.
    let receiver_shared_secret = decapsulate(&recipient_private_key, &kem_ciphertext);
    let receiver_key = derive_key(&receiver_shared_secret, protocol_salt, key_context)?;

    let opened = open(&receiver_key, authenticated_metadata, &sealed)?;

    // Consume authenticated plaintext inside the scoped borrow. Do not log,
    // retain, or copy secret material or sensitive plaintext.
    let matches = opened.with_bytes(|plaintext| plaintext == application_payload);
    assert!(matches, "opened plaintext differs from the sent payload");

    Ok(())
}
