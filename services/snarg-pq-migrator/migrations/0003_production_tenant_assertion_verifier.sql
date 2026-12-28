-- Production protected Tenant Assertion v1 verification and challenge consumption.
-- Requires the operator-installed snarg_pq_ed25519 0.1.1 extension in
-- snarg_provider, with provider helpers owned by snarg_identity_owner and
-- EXECUTE granted only to that owner. The SQLx migrator never installs or
-- upgrades the superuser-only native extension.
--
-- The wrapper authenticates the exact payload bytes against the registered
-- anchor, binds every identity/context claim to independently supplied
-- expectations and the database-issued challenge, then consumes the challenge.
-- It returns no public key or raw nonce and grants no runtime privileges.

SET LOCAL ROLE snarg_identity_owner;

CREATE FUNCTION snarg_identity.verify_and_consume_tenant_assertion_v1(
    p_payload bytea,
    p_signature bytea,
    p_expected_tenant_id text,
    p_expected_subject_id text,
    p_expected_actor_type smallint,
    p_expected_issuer text,
    p_expected_audience text,
    p_expected_operation_scope text
)
RETURNS TABLE (
    consumed_challenge_id bigint,
    trust_anchor_id bigint,
    trust_anchor_record_version bigint,
    tenant_id text,
    subject_id text,
    actor_type smallint,
    membership_version text,
    decision_id bytea,
    nonce_sha256 bytea,
    verified_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity, snarg_provider
AS $fn$
DECLARE
    v_claims text[];
    v_anchor record;
    v_challenge snarg_identity.tenant_assertion_challenges%ROWTYPE;
    v_nonce bytea;
    v_nonce_sha256 bytea;
    v_now timestamptz;
    v_consumed_id bigint;
    v_consumed_pid integer;
    v_consumed_xid text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'Tenant Assertion verification requires READ COMMITTED isolation'
            USING ERRCODE = '25001';
    END IF;
    IF p_payload IS NULL OR p_signature IS NULL
       OR p_expected_tenant_id IS NULL
       OR octet_length(p_expected_tenant_id) NOT BETWEEN 1 AND 128
       OR p_expected_subject_id IS NULL
       OR octet_length(p_expected_subject_id) NOT BETWEEN 1 AND 256
       OR p_expected_actor_type IS NULL OR p_expected_actor_type NOT BETWEEN 0 AND 255
       OR p_expected_issuer IS NULL
       OR octet_length(p_expected_issuer) NOT BETWEEN 1 AND 128
       OR p_expected_audience IS NULL
       OR octet_length(p_expected_audience) NOT BETWEEN 1 AND 128
       OR p_expected_operation_scope IS NULL
       OR octet_length(p_expected_operation_scope) NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION 'expected Tenant Assertion identity and scope fields are invalid'
            USING ERRCODE = '22023';
    END IF;

    -- Parsing is untrusted: it supplies only selectors and candidate claims.
    -- Authentication below always covers the original p_payload bytes.
    v_claims := snarg_provider.snarg_pq_tenant_assertion_v1_claims(p_payload);
    IF v_claims IS NULL OR cardinality(v_claims) <> 14
       OR array_position(v_claims, NULL) IS NOT NULL THEN
        RAISE EXCEPTION 'malformed Tenant Assertion v1 payload'
            USING ERRCODE = '22000';
    END IF;

    IF v_claims[1] <> p_expected_tenant_id
       OR v_claims[2] <> p_expected_subject_id
       OR v_claims[3] <> p_expected_actor_type::text
       OR v_claims[4] <> p_expected_issuer
       OR v_claims[5] <> p_expected_audience
       OR v_claims[7] <> p_expected_operation_scope THEN
        RAISE EXCEPTION 'Tenant Assertion claims do not match independently established identity and scope'
            USING ERRCODE = '28000';
    END IF;
    IF v_claims[8] !~ '^[0-9]+$'
       OR v_claims[9] !~ '^[0-9]+$'
       OR v_claims[10] !~ '^[0-9]+$'
       OR v_claims[11] !~ '^[0-9]+$'
       OR v_claims[13] !~ '^[0-9]+$'
       OR v_claims[12] !~ '^[0-9a-f]{64}$'
       OR v_claims[14] !~ '^[0-9a-f]{32}$' THEN
        RAISE EXCEPTION 'Tenant Assertion contains an invalid numeric or byte claim encoding'
            USING ERRCODE = '22000';
    END IF;

    -- Lock order is mandatory: trusted anchor scope/revisions, then challenge.
    SELECT a.* INTO STRICT v_anchor
      FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
          v_claims[4], v_claims[6], v_claims[5]
      ) AS a;
    IF v_anchor.signature_algorithm <> 1
       OR octet_length(v_anchor.public_key) <> 32 THEN
        RAISE EXCEPTION 'registered Tenant Assertion signature algorithm is unsupported'
            USING ERRCODE = '22000';
    END IF;

    v_nonce := decode(v_claims[12], 'hex');
    v_nonce_sha256 := sha256(v_nonce);

    SELECT c.* INTO v_challenge
      FROM snarg_identity.tenant_assertion_challenges c
     WHERE c.nonce_sha256 = v_nonce_sha256
       AND c.expected_issuer = p_expected_issuer
       AND c.expected_audience = p_expected_audience
       AND c.expected_operation_scope = p_expected_operation_scope
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Tenant Assertion has no matching database-issued challenge'
            USING ERRCODE = 'P0002';
    END IF;

    -- Sample DB time only after both required locks have been acquired.
    v_now := clock_timestamp();
    IF v_challenge.state <> 'pending'
       OR v_challenge.expires_at <= v_now
       OR v_challenge.issued_backend_pid <> pg_backend_pid()
       OR v_challenge.issued_transaction_id <> pg_current_xact_id()
       OR v_claims[8]::numeric <> floor(extract(epoch FROM v_challenge.issued_at))
       OR v_claims[9]::numeric <> floor(extract(epoch FROM v_challenge.expires_at))
       OR v_claims[10]::numeric <> v_challenge.issued_backend_pid::numeric
       OR v_claims[11]::numeric <> v_challenge.issued_transaction_id::text::numeric
       OR v_claims[8]::numeric > floor(extract(epoch FROM v_now))
       OR v_claims[9]::numeric <= floor(extract(epoch FROM v_now))
       OR v_claims[9]::numeric <= v_claims[8]::numeric
       OR v_claims[9]::numeric - v_claims[8]::numeric > 60 THEN
        RAISE EXCEPTION 'Tenant Assertion claims do not match a live challenge in this transaction'
            USING ERRCODE = '28000';
    END IF;

    -- Never verify a caller-selected key. The key comes only from the locked,
    -- exact issuer/key_id/audience registry tuple.
    IF NOT snarg_provider.snarg_pq_verify_tenant_assertion_v1(
        p_payload, v_anchor.public_key, p_signature
    ) THEN
        RAISE EXCEPTION 'Tenant Assertion v1 signature verification failed'
            USING ERRCODE = '22000';
    END IF;

    -- Challenge consumption occurs only after signature and all claim checks.
    SELECT c.consumed_challenge_id, c.backend_pid, c.transaction_id
      INTO v_consumed_id, v_consumed_pid, v_consumed_xid
      FROM snarg_identity.consume_tenant_assertion_challenge(
          v_nonce_sha256,
          p_expected_issuer,
          p_expected_audience,
          p_expected_operation_scope
      ) AS c;
    IF v_consumed_pid <> pg_backend_pid()
       OR v_consumed_xid <> pg_current_xact_id()::text
       OR v_consumed_id <> v_challenge.challenge_id THEN
        RAISE EXCEPTION 'consumed challenge context changed unexpectedly'
            USING ERRCODE = '28000';
    END IF;

    RETURN QUERY SELECT
        v_consumed_id,
        v_anchor.trust_anchor_id,
        v_anchor.record_version,
        v_claims[1],
        v_claims[2],
        v_claims[3]::smallint,
        v_claims[13],
        decode(v_claims[14], 'hex'),
        v_nonce_sha256,
        v_now;
END
$fn$;

REVOKE ALL ON FUNCTION snarg_identity.verify_and_consume_tenant_assertion_v1(
    bytea, bytea, text, text, smallint, text, text, text
) FROM PUBLIC;

RESET ROLE;
