-- Narrow runtime smoke test for the pinned pgsodium Ed25519 verifier API.
-- This proves API availability and detached-signature behavior only. It does not
-- prove tenant isolation, key custody, transaction binding, or pool safety.
DO $$
DECLARE
    kp record;
    message_bytes bytea := convert_to('snarg-pq-pgsodium-runtime-smoke-v1', 'UTF8');
    altered_bytes bytea := convert_to('snarg-pq-pgsodium-runtime-smoke-v2', 'UTF8');
    signature_bytes bytea;
BEGIN
    IF current_setting('server_version_num')::integer / 10000 <> 16 THEN
        RAISE EXCEPTION 'expected PostgreSQL 16, got server_version %', current_setting('server_version');
    END IF;

    IF to_regprocedure('pgsodium.crypto_sign_verify_detached(bytea,bytea,bytea)') IS NULL THEN
        RAISE EXCEPTION 'required pgsodium detached-signature verifier is missing';
    END IF;

    SELECT * INTO STRICT kp FROM pgsodium.crypto_sign_new_keypair();
    signature_bytes := pgsodium.crypto_sign_detached(message_bytes, kp.secret);

    IF NOT pgsodium.crypto_sign_verify_detached(signature_bytes, message_bytes, kp.public) THEN
        RAISE EXCEPTION 'valid detached signature was rejected';
    END IF;

    IF pgsodium.crypto_sign_verify_detached(signature_bytes, altered_bytes, kp.public) THEN
        RAISE EXCEPTION 'tampered message was accepted';
    END IF;

    IF pgsodium.crypto_sign_verify_detached(signature_bytes, message_bytes, decode(repeat('00', 32), 'hex')) THEN
        RAISE EXCEPTION 'signature verified with unrelated public key';
    END IF;

    RAISE NOTICE 'pgsodium detached-signature positive and negative checks passed';
END
$$;

SELECT current_setting('server_version') AS postgres_version,
       extversion AS pgsodium_version
  FROM pg_extension
 WHERE extname = 'pgsodium';
