-- Preparatory Tenant Assertion v1 challenge storage and state transition.
-- TEST FIXTURE ONLY. This file is intentionally outside the production migrator.
-- No runtime grants, issuance authentication, rate limiter, or production rollout.

SET LOCAL ROLE snarg_control_owner;

CREATE TABLE snarg_control.tenant_assertion_challenges (
    challenge_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    nonce_sha256 bytea NOT NULL UNIQUE
        CHECK (octet_length(nonce_sha256) = 32),
    expected_issuer text COLLATE "C" NOT NULL
        CHECK (octet_length(expected_issuer) BETWEEN 1 AND 128),
    expected_audience text COLLATE "C" NOT NULL
        CHECK (octet_length(expected_audience) BETWEEN 1 AND 128),
    issued_at timestamptz NOT NULL,
    issued_backend_pid integer NOT NULL CHECK (issued_backend_pid > 0),
    issued_transaction_id xid8 NOT NULL,
    expires_at timestamptz NOT NULL,
    state text NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'consumed')),
    consumed_at timestamptz,
    consumed_backend_pid integer,
    consumed_transaction_id xid8,
    CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '60 seconds'),
    CHECK (
        (state = 'pending'
         AND consumed_at IS NULL
         AND consumed_backend_pid IS NULL
         AND consumed_transaction_id IS NULL)
        OR
        (state = 'consumed'
         AND consumed_at IS NOT NULL
         AND consumed_backend_pid IS NOT NULL
         AND consumed_backend_pid > 0
         AND consumed_transaction_id IS NOT NULL
         AND consumed_at >= issued_at
         AND consumed_at < expires_at)
    )
);

COMMENT ON TABLE snarg_control.tenant_assertion_challenges IS
    'Test-fixture challenge state. Stores SHA-256 nonce digest only; never raw nonce bytes.';
COMMENT ON COLUMN snarg_control.tenant_assertion_challenges.consumed_transaction_id IS
    'Database-derived top-level xid8 captured by the consuming transaction.';

CREATE FUNCTION snarg_control.guard_tenant_assertion_challenge()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $fn$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'challenge evidence cannot be deleted'
            USING ERRCODE = '55000';
    END IF;

    IF OLD.state <> 'pending' OR NEW.state <> 'consumed'
       OR NEW.challenge_id IS DISTINCT FROM OLD.challenge_id
       OR NEW.nonce_sha256 IS DISTINCT FROM OLD.nonce_sha256
       OR NEW.expected_issuer IS DISTINCT FROM OLD.expected_issuer
       OR NEW.expected_audience IS DISTINCT FROM OLD.expected_audience
       OR NEW.issued_at IS DISTINCT FROM OLD.issued_at
       OR NEW.issued_backend_pid IS DISTINCT FROM OLD.issued_backend_pid
       OR NEW.issued_transaction_id IS DISTINCT FROM OLD.issued_transaction_id
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
       OR NEW.consumed_at IS NULL
       OR NEW.consumed_backend_pid IS NULL
       OR NEW.consumed_transaction_id IS NULL
       OR NEW.consumed_at < OLD.issued_at
       OR NEW.consumed_at >= OLD.expires_at
       OR NEW.consumed_backend_pid IS DISTINCT FROM pg_backend_pid()
       OR NEW.consumed_transaction_id IS DISTINCT FROM pg_current_xact_id() THEN
        RAISE EXCEPTION 'challenge permits only one pending-to-consumed transition'
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$fn$;

CREATE TRIGGER tenant_assertion_challenge_lifecycle_guard
    BEFORE UPDATE OR DELETE ON snarg_control.tenant_assertion_challenges
    FOR EACH ROW EXECUTE FUNCTION snarg_control.guard_tenant_assertion_challenge();

CREATE FUNCTION snarg_control.reject_tenant_assertion_challenge_truncate()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $fn$
BEGIN
    RAISE EXCEPTION 'challenge evidence cannot be truncated'
        USING ERRCODE = '55000';
END
$fn$;

CREATE TRIGGER tenant_assertion_challenge_no_truncate
    BEFORE TRUNCATE ON snarg_control.tenant_assertion_challenges
    FOR EACH STATEMENT EXECUTE FUNCTION snarg_control.reject_tenant_assertion_challenge_truncate();

-- The caller supplies only a SHA-256 digest and independently established
-- issuer/audience context. Raw nonce bytes are never accepted or persisted here.
-- This function is intentionally not granted to any application runtime role.
CREATE FUNCTION snarg_control.issue_tenant_assertion_challenge(
    p_nonce_sha256 bytea,
    p_expected_issuer text,
    p_expected_audience text
)
RETURNS TABLE (
    issued_challenge_id bigint,
    issued_at timestamptz,
    expires_at timestamptz,
    backend_pid integer,
    transaction_id text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control
AS $fn$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_backend_pid integer := pg_backend_pid();
    v_transaction_id xid8 := pg_current_xact_id();
BEGIN
    IF p_nonce_sha256 IS NULL OR octet_length(p_nonce_sha256) <> 32 THEN
        RAISE EXCEPTION 'challenge digest must contain exactly 32 bytes'
            USING ERRCODE = '22023';
    END IF;
    IF p_expected_issuer IS NULL OR octet_length(p_expected_issuer) NOT BETWEEN 1 AND 128
       OR p_expected_audience IS NULL OR octet_length(p_expected_audience) NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION 'issuer and audience must be non-empty and within v1 bounds'
            USING ERRCODE = '22023';
    END IF;

    RETURN QUERY
    INSERT INTO snarg_control.tenant_assertion_challenges AS c
        (nonce_sha256, expected_issuer, expected_audience, issued_at,
         issued_backend_pid, issued_transaction_id, expires_at)
    VALUES
        (p_nonce_sha256, p_expected_issuer, p_expected_audience,
         v_now, v_backend_pid, v_transaction_id, v_now + interval '60 seconds')
    RETURNING c.challenge_id, c.issued_at, c.expires_at,
              c.issued_backend_pid, c.issued_transaction_id::text;
END
$fn$;

-- Must be invoked inside the same explicit top-level transaction and pinned
-- backend that will verify the trusted anchor, bind identity, authorize, audit,
-- and execute protected work. The function never commits or opens a transaction.
CREATE FUNCTION snarg_control.consume_tenant_assertion_challenge(
    p_nonce_sha256 bytea,
    p_issuer text,
    p_audience text
)
RETURNS TABLE (
    consumed_challenge_id bigint,
    backend_pid integer,
    transaction_id text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control
AS $fn$
DECLARE
    v_challenge snarg_control.tenant_assertion_challenges%ROWTYPE;
    v_consumed_at timestamptz;
    v_backend_pid integer;
    v_transaction_id xid8;
BEGIN
    IF p_nonce_sha256 IS NULL OR octet_length(p_nonce_sha256) <> 32 THEN
        RAISE EXCEPTION 'challenge digest must contain exactly 32 bytes'
            USING ERRCODE = '22023';
    END IF;

    SELECT c.*
      INTO v_challenge
      FROM snarg_control.tenant_assertion_challenges AS c
     WHERE c.nonce_sha256 = p_nonce_sha256
       AND c.expected_issuer = p_issuer
       AND c.expected_audience = p_audience
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'challenge is unknown for this issuer and audience'
            USING ERRCODE = 'P0002';
    END IF;

    -- Capture time only after the row lock has been acquired. A lock wait must
    -- not allow a challenge to pass using a timestamp from before expiry.
    v_consumed_at := clock_timestamp();

    IF v_challenge.state <> 'pending' THEN
        RAISE EXCEPTION 'challenge has already been consumed'
            USING ERRCODE = '55000';
    END IF;
    IF v_challenge.expires_at <= v_consumed_at THEN
        RAISE EXCEPTION 'challenge has expired'
            USING ERRCODE = '22023';
    END IF;

    v_backend_pid := pg_backend_pid();
    v_transaction_id := pg_current_xact_id();

    IF v_challenge.issued_backend_pid IS DISTINCT FROM v_backend_pid
       OR v_challenge.issued_transaction_id IS DISTINCT FROM v_transaction_id THEN
        RAISE EXCEPTION 'challenge must be verified in its issuing backend and top-level transaction'
            USING ERRCODE = '28000';
    END IF;

    UPDATE snarg_control.tenant_assertion_challenges AS c
       SET state = 'consumed',
           consumed_at = v_consumed_at,
           consumed_backend_pid = v_backend_pid,
           consumed_transaction_id = v_transaction_id
     WHERE c.challenge_id = v_challenge.challenge_id
       AND c.state = 'pending';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'challenge was concurrently consumed'
            USING ERRCODE = '55000';
    END IF;

    RETURN QUERY
    SELECT v_challenge.challenge_id, v_backend_pid, v_transaction_id::text;
END
$fn$;

REVOKE ALL ON snarg_control.tenant_assertion_challenges FROM PUBLIC;
REVOKE ALL ON SEQUENCE snarg_control.tenant_assertion_challenges_challenge_id_seq FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_control.guard_tenant_assertion_challenge() FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_control.reject_tenant_assertion_challenge_truncate() FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_control.issue_tenant_assertion_challenge(bytea, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_control.consume_tenant_assertion_challenge(bytea, text, text) FROM PUBLIC;

RESET ROLE;
