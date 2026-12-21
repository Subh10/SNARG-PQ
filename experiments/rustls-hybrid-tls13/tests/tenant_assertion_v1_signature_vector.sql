-- Independent PostgreSQL Ed25519 verification of the published binary v1 vector.
-- Disposable CI conformance test only; does not implement the v1 payload parser,
-- authority checks, nonce consumption, or production key custody.
DO $$
DECLARE
    domain_bytes bytea := decode(
        '534e4152472d50512f54454e414e542d415353455254494f4e2f763100', 'hex'
    );
    payload_bytes bytea := decode(
        '534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f',
        'hex'
    );
    public_key_bytes bytea := decode(
        'ebc198b8b8bfae7723278c3b31629f29de72829797ccc8c2ccce6d9436a4cff2',
        'hex'
    );
    signature_bytes bytea := decode(
        'd0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01',
        'hex'
    );
BEGIN
    IF octet_length(domain_bytes) <> 29
       OR octet_length(payload_bytes) <> 199
       OR octet_length(public_key_bytes) <> 32
       OR octet_length(signature_bytes) <> 64 THEN
        RAISE EXCEPTION 'published tenant assertion v1 vector has unexpected byte lengths';
    END IF;

    IF NOT pgsodium.crypto_sign_verify_detached(
        signature_bytes, domain_bytes || payload_bytes, public_key_bytes
    ) THEN
        RAISE EXCEPTION 'PostgreSQL rejected the published Ed25519 DOMAIN || PAYLOAD vector';
    END IF;

    IF pgsodium.crypto_sign_verify_detached(
        signature_bytes, domain_bytes || set_byte(payload_bytes, 12, get_byte(payload_bytes, 12) # 1),
        public_key_bytes
    ) THEN
        RAISE EXCEPTION 'PostgreSQL accepted a tampered v1 payload';
    END IF;

    IF pgsodium.crypto_sign_verify_detached(
        signature_bytes, payload_bytes, public_key_bytes
    ) THEN
        RAISE EXCEPTION 'PostgreSQL accepted signature without the required domain prefix';
    END IF;

    RAISE NOTICE 'PASS: PostgreSQL verifies exact SNARG-PQ tenant assertion v1 DOMAIN || PAYLOAD vector and rejects tampering/domain omission';
END
$$;
