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

-- Consume is a single conditional UPDATE. Concurrent callbacks for the same
-- state serialize on the row; only one can receive the encrypted payload.
CREATE FUNCTION aegis_authority.consume_oidc_login_transaction(
    p_state_hash bytea,
    p_browser_binding_hash bytea
) RETURNS TABLE(encrypted_payload bytea)
LANGUAGE sql
VOLATILE
SECURITY INVOKER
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
REVOKE ALL ON FUNCTION aegis_authority.consume_oidc_login_transaction(bytea, bytea) FROM PUBLIC;

COMMIT;
