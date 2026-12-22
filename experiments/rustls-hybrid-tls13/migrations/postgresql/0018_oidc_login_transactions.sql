-- SNARG-PQ: short-lived, pre-authentication OIDC login transactions.
-- Secrets are stored only as an application-encrypted AEAD envelope. The
-- encryption key MUST live outside PostgreSQL (KMS/secret manager).
BEGIN;

CREATE TABLE aegis_authority.oidc_login_transactions (
    state_hash bytea PRIMARY KEY CHECK (octet_length(state_hash) = 32),
    browser_binding_hash bytea NOT NULL CHECK (octet_length(browser_binding_hash) = 32),
    encrypted_payload bytea NOT NULL CHECK (octet_length(encrypted_payload) BETWEEN 1 AND 16384),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    CHECK (expires_at > created_at),
    CHECK (expires_at <= created_at + interval '10 minutes'),
    CHECK (consumed_at IS NULL OR consumed_at >= created_at)
);

CREATE INDEX oidc_login_transactions_expiry_idx
    ON aegis_authority.oidc_login_transactions (expires_at)
    WHERE consumed_at IS NULL;

-- Only these narrowly scoped SECURITY DEFINER functions may access the table.
-- They use a fixed search_path and accept only fixed-size digests / encrypted bytes.
CREATE FUNCTION aegis_authority.store_oidc_login_transaction(
    p_state_hash bytea,
    p_browser_binding_hash bytea,
    p_encrypted_payload bytea,
    p_ttl_seconds integer
) RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $fn$
BEGIN
    IF octet_length(p_state_hash) <> 32
       OR octet_length(p_browser_binding_hash) <> 32
       OR octet_length(p_encrypted_payload) NOT BETWEEN 1 AND 16384
       OR p_ttl_seconds NOT BETWEEN 60 AND 600 THEN
        RAISE EXCEPTION 'invalid OIDC login transaction parameters';
    END IF;
    INSERT INTO aegis_authority.oidc_login_transactions
      (state_hash, browser_binding_hash, encrypted_payload, expires_at)
    VALUES
      (p_state_hash, p_browser_binding_hash, p_encrypted_payload,
       clock_timestamp() + make_interval(secs => p_ttl_seconds));
END;
$fn$;

-- Consume is a single conditional UPDATE. Concurrent callbacks for the same
-- state serialize on the row; only one can receive the encrypted payload.
CREATE FUNCTION aegis_authority.consume_oidc_login_transaction(
    p_state_hash bytea,
    p_browser_binding_hash bytea
) RETURNS TABLE(encrypted_payload bytea)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $fn$
    UPDATE aegis_authority.oidc_login_transactions AS tx
       SET consumed_at = clock_timestamp()
     WHERE tx.state_hash = p_state_hash
       AND tx.browser_binding_hash = p_browser_binding_hash
       AND tx.consumed_at IS NULL
       AND tx.expires_at > clock_timestamp()
     RETURNING tx.encrypted_payload;
$fn$;

REVOKE ALL ON aegis_authority.oidc_login_transactions FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.store_oidc_login_transaction(bytea, bytea, bytea, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.consume_oidc_login_transaction(bytea, bytea) FROM PUBLIC;

COMMIT;
