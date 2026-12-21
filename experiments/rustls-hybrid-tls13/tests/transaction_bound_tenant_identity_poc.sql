-- Experimental transaction-bound tenant identity verifier.
-- This first PoC intentionally omits production broker authentication,
-- production key custody/rotation, challenge cleanup, and comprehensive
-- deployment coverage. The separate Python harness exercises one PgBouncer
-- transaction-pooling configuration; it is not a production pooler guarantee.
-- This is a disposable PostgreSQL 16 PoC, NOT a production migration.
-- A separate test harness must create LOGIN runtime roles and provision only
-- public keys. The broker private key must remain outside PostgreSQL.
--
-- Protocol: begin explicit transaction -> issue_challenge() -> broker signs
-- canonical JSONB text containing returned nonce/backend_pid/txid -> verify
-- on the SAME backend and transaction -> perform tenant-scoped work -> commit.
-- Do not use this with autocommit split calls.

-- pgsodium's DDL event trigger reads this custom setting on ALTER OWNER.
-- Disable only that optional masking trigger for this isolated test schema setup.
SET pgsodium.enable_event_trigger = off;

BEGIN;

CREATE ROLE snarg_identity_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE SCHEMA snarg_identity AUTHORIZATION snarg_identity_owner;
REVOKE ALL ON SCHEMA snarg_identity FROM PUBLIC;
GRANT USAGE ON SCHEMA pgsodium TO snarg_identity_owner;
GRANT EXECUTE ON FUNCTION pgsodium.randombytes_buf(integer) TO snarg_identity_owner;
GRANT EXECUTE ON FUNCTION pgsodium.crypto_sign_verify_detached(bytea, bytea, bytea) TO snarg_identity_owner;

CREATE TABLE snarg_identity.trusted_keys (
    key_id text PRIMARY KEY CHECK (length(key_id) BETWEEN 1 AND 64),
    issuer text NOT NULL,
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    active boolean NOT NULL DEFAULT true
);

CREATE TABLE snarg_identity.challenges (
    nonce bytea PRIMARY KEY CHECK (octet_length(nonce) = 32),
    backend_pid integer NOT NULL,
    transaction_id text NOT NULL,
    consumed boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE snarg_identity.bindings (
    backend_pid integer NOT NULL,
    transaction_id text NOT NULL,
    tenant_id text NOT NULL,
    subject_id text NOT NULL,
    actor_type text NOT NULL CHECK (actor_type IN ('human', 'service', 'worker')),
    issuer text NOT NULL,
    audience text NOT NULL,
    operation_scope text NOT NULL,
    membership_version numeric(20,0) NOT NULL CHECK (membership_version >= 0),
    decision_id bytea NOT NULL CHECK (octet_length(decision_id) = 16),
    verified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (backend_pid, transaction_id)
);

CREATE TABLE snarg_identity.tenant_records (
    tenant_id text NOT NULL,
    record_id text NOT NULL,
    payload text NOT NULL,
    PRIMARY KEY (tenant_id, record_id)
);

ALTER TABLE snarg_identity.challenges OWNER TO snarg_identity_owner;
ALTER TABLE snarg_identity.bindings OWNER TO snarg_identity_owner;
ALTER TABLE snarg_identity.trusted_keys OWNER TO snarg_identity_owner;
ALTER TABLE snarg_identity.tenant_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE snarg_identity.tenant_records FORCE ROW LEVEL SECURITY;

CREATE FUNCTION snarg_identity.issue_challenge()
RETURNS TABLE(nonce_hex text, backend_pid integer, transaction_id text)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $$
DECLARE
    v_nonce bytea;
    v_pid integer := pg_backend_pid();
    v_xid text := pg_current_xact_id()::text;
BEGIN
    v_nonce := pgsodium.randombytes_buf(32);
    INSERT INTO snarg_identity.challenges(nonce, backend_pid, transaction_id)
    VALUES (v_nonce, v_pid, v_xid);
    RETURN QUERY SELECT encode(v_nonce, 'hex'), v_pid, v_xid;
END;
$$;

CREATE OR REPLACE FUNCTION snarg_identity.decode_tenant_assertion_v1(p_payload bytea)
RETURNS jsonb
SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
LANGUAGE plpgsql
AS $function$
DECLARE
    v_offset integer := 0;
    v_len integer;
    v_value numeric;
    v_text text;
    v_actor integer;
    v_issued numeric;
    v_expires numeric;
    v_result jsonb := '{}'::jsonb;
    v_field text;
    v_max integer;
BEGIN
    IF p_payload IS NULL OR octet_length(p_payload) > 939 THEN
        RAISE EXCEPTION 'payload too large or null' USING ERRCODE = '22023';
    END IF;
    IF octet_length(p_payload) < 10 THEN
        RAISE EXCEPTION 'truncated envelope' USING ERRCODE = '22000';
    END IF;
    IF substring(p_payload FROM 1 FOR 8) <> convert_to('SNARGTID', 'UTF8') THEN
        RAISE EXCEPTION 'invalid magic' USING ERRCODE = '22000';
    END IF;
    v_offset := 8;
    IF get_byte(p_payload, v_offset) <> 1 OR get_byte(p_payload, v_offset + 1) <> 1 THEN
        RAISE EXCEPTION 'unsupported version or algorithm' USING ERRCODE = '22000';
    END IF;
    v_offset := v_offset + 2;

    -- Length-prefixed UTF-8 fields: field order and limits are fixed by v1.
    FOREACH v_field IN ARRAY ARRAY['tenant_id','subject_id','issuer','audience','key_id','operation_scope']
    LOOP
        v_max := CASE v_field
            WHEN 'tenant_id' THEN 128 WHEN 'subject_id' THEN 256
            WHEN 'issuer' THEN 128 WHEN 'audience' THEN 128
            WHEN 'key_id' THEN 64 ELSE 128 END;
        IF v_offset + 2 > octet_length(p_payload) THEN
            RAISE EXCEPTION 'truncated length for %', v_field USING ERRCODE = '22000';
        END IF;
        v_len := get_byte(p_payload, v_offset) * 256 + get_byte(p_payload, v_offset + 1);
        v_offset := v_offset + 2;
        IF v_len < 1 OR v_len > v_max OR v_offset + v_len > octet_length(p_payload) THEN
            RAISE EXCEPTION 'invalid length for %', v_field USING ERRCODE = '22000';
        END IF;
        IF position(decode('00','hex') IN substring(p_payload FROM v_offset + 1 FOR v_len)) > 0 THEN
            RAISE EXCEPTION 'NUL in %', v_field USING ERRCODE = '22000';
        END IF;
        BEGIN
            v_text := convert_from(substring(p_payload FROM v_offset + 1 FOR v_len), 'UTF8');
        EXCEPTION WHEN character_not_in_repertoire OR untranslatable_character THEN
            RAISE EXCEPTION 'invalid UTF-8 in %', v_field USING ERRCODE = '22021';
        END;
        v_result := v_result || jsonb_build_object(v_field, v_text);
        v_offset := v_offset + v_len;
        IF v_field = 'subject_id' THEN
            IF v_offset >= octet_length(p_payload) THEN
                RAISE EXCEPTION 'missing actor type' USING ERRCODE = '22000';
            END IF;
            v_actor := get_byte(p_payload, v_offset);
            IF v_actor NOT BETWEEN 1 AND 3 THEN
                RAISE EXCEPTION 'invalid actor type' USING ERRCODE = '22000';
            END IF;
            v_result := v_result || jsonb_build_object('actor_type', v_actor);
            v_offset := v_offset + 1;
        END IF;
    END LOOP;

    -- issued_at and expires_at are unsigned big-endian u64 values.
    IF v_offset + 16 > octet_length(p_payload) THEN
        RAISE EXCEPTION 'truncated timestamps' USING ERRCODE = '22000';
    END IF;
    v_issued := 0;
    FOR v_len IN 0..7 LOOP
        v_issued := v_issued * 256 + get_byte(p_payload, v_offset + v_len);
    END LOOP;
    v_offset := v_offset + 8;
    v_expires := 0;
    FOR v_len IN 0..7 LOOP
        v_expires := v_expires * 256 + get_byte(p_payload, v_offset + v_len);
    END LOOP;
    v_offset := v_offset + 8;
    IF v_expires <= v_issued OR v_expires - v_issued > 60 THEN
        RAISE EXCEPTION 'invalid assertion lifetime' USING ERRCODE = '22000';
    END IF;
    v_result := v_result || jsonb_build_object('issued_at', v_issued::text, 'expires_at', v_expires::text);

    -- backend_pid u32 and transaction_id u64.
    v_value := 0;
    FOR v_len IN 0..3 LOOP
        IF v_offset + v_len >= octet_length(p_payload) THEN
            RAISE EXCEPTION 'truncated backend pid' USING ERRCODE = '22000';
        END IF;
        v_value := v_value * 256 + get_byte(p_payload, v_offset + v_len);
    END LOOP;
    v_result := v_result || jsonb_build_object('backend_pid', v_value::text);
    v_offset := v_offset + 4;
    v_value := 0;
    FOR v_len IN 0..7 LOOP
        IF v_offset + v_len >= octet_length(p_payload) THEN
            RAISE EXCEPTION 'truncated transaction id' USING ERRCODE = '22000';
        END IF;
        v_value := v_value * 256 + get_byte(p_payload, v_offset + v_len);
    END LOOP;
    v_result := v_result || jsonb_build_object('transaction_id', v_value::text);
    v_offset := v_offset + 8;

    IF v_offset + 56 <> octet_length(p_payload) THEN
        RAISE EXCEPTION 'invalid fixed-field remainder or trailing bytes' USING ERRCODE = '22000';
    END IF;
    v_result := v_result || jsonb_build_object(
        'nonce', encode(substring(p_payload FROM v_offset + 1 FOR 32), 'hex')
    );
    v_offset := v_offset + 32;
    v_value := 0;
    FOR v_len IN 0..7 LOOP
        v_value := v_value * 256 + get_byte(p_payload, v_offset + v_len);
    END LOOP;
    v_result := v_result || jsonb_build_object('membership_version', v_value::text);
    v_offset := v_offset + 8;
    v_result := v_result || jsonb_build_object(
        'decision_id', encode(substring(p_payload FROM v_offset + 1 FOR 16), 'hex')
    );
    v_offset := v_offset + 16;
    IF v_offset <> octet_length(p_payload) THEN
        RAISE EXCEPTION 'decoder did not consume complete payload' USING ERRCODE = '22000';
    END IF;
    RETURN v_result;
END
$function$;

CREATE FUNCTION snarg_identity.verify_assertion(p_assertion bytea, p_signature bytea)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $$
DECLARE
    v_claims jsonb;
    v_domain_payload bytea;
    v_actor_type text;
    v_key snarg_identity.trusted_keys%ROWTYPE;
    v_nonce bytea;
    v_pid integer;
    v_xid text;
    v_now bigint := extract(epoch FROM clock_timestamp())::bigint;
BEGIN
    IF p_assertion IS NULL OR octet_length(p_assertion) = 0
       OR octet_length(p_assertion) > 4096
       OR p_signature IS NULL OR octet_length(p_signature) <> 64 THEN
        RETURN false;
    END IF;

    BEGIN
        v_claims := snarg_identity.decode_tenant_assertion_v1(p_assertion);
    EXCEPTION WHEN others THEN
        RETURN false;
    END;

    IF v_claims->>'audience' <> 'snarg-pq-postgresql' THEN
        RETURN false;
    END IF;

    v_actor_type := CASE v_claims->>'actor_type'
        WHEN '1' THEN 'human' WHEN '2' THEN 'service' WHEN '3' THEN 'worker'
        ELSE NULL END;
    IF v_actor_type IS NULL THEN
        RETURN false;
    END IF;

    IF (v_claims->>'issued_at')::numeric > v_now + 30
       OR (v_claims->>'expires_at')::numeric < v_now THEN
        RETURN false;
    END IF;

    v_pid := pg_backend_pid();
    v_xid := pg_current_xact_id()::text;
    v_nonce := decode(v_claims->>'nonce', 'hex');

    IF (v_claims->>'backend_pid')::numeric <> v_pid
       OR (v_claims->>'transaction_id')::numeric <> v_xid::numeric THEN
        RETURN false;
    END IF;

    SELECT * INTO v_key
      FROM snarg_identity.trusted_keys
     WHERE key_id = v_claims->>'key_id'
       AND issuer = v_claims->>'issuer'
       AND active;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    v_domain_payload := convert_to('SNARG-PQ/TENANT-ASSERTION/v1', 'UTF8')
        || decode('00', 'hex') || p_assertion;
    IF NOT pgsodium.crypto_sign_verify_detached(
        p_signature, v_domain_payload, v_key.public_key
    ) THEN
        RETURN false;
    END IF;

    UPDATE snarg_identity.challenges
       SET consumed = true
     WHERE nonce = v_nonce
       AND backend_pid = v_pid
       AND transaction_id = v_xid
       AND consumed = false;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    INSERT INTO snarg_identity.bindings(
        backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
        audience, operation_scope, membership_version, decision_id
    ) VALUES (
        v_pid, v_xid, v_claims->>'tenant_id', v_claims->>'subject_id',
        v_actor_type, v_claims->>'issuer', v_claims->>'audience',
        v_claims->>'operation_scope', (v_claims->>'membership_version')::numeric,
        decode(v_claims->>'decision_id', 'hex')
    );

    RETURN true;
EXCEPTION
    WHEN others THEN
        -- Fail closed; callers receive no parser or key-registry details.
        RETURN false;
END;
$$;

CREATE FUNCTION snarg_identity.current_tenant_id()
RETURNS text
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $$
    SELECT b.tenant_id
      FROM snarg_identity.bindings AS b
     WHERE b.backend_pid = pg_backend_pid()
       AND b.transaction_id = pg_current_xact_id()::text
$$;

ALTER FUNCTION snarg_identity.issue_challenge() OWNER TO snarg_identity_owner;
ALTER FUNCTION snarg_identity.decode_tenant_assertion_v1(bytea) OWNER TO snarg_identity_owner;
ALTER FUNCTION snarg_identity.verify_assertion(bytea, bytea) OWNER TO snarg_identity_owner;
ALTER FUNCTION snarg_identity.current_tenant_id() OWNER TO snarg_identity_owner;

CREATE POLICY tenant_records_isolation ON snarg_identity.tenant_records
    USING (tenant_id = snarg_identity.current_tenant_id())
    WITH CHECK (tenant_id = snarg_identity.current_tenant_id());

REVOKE ALL ON ALL TABLES IN SCHEMA snarg_identity FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA snarg_identity FROM PUBLIC;
REVOKE ALL ON SCHEMA snarg_identity FROM PUBLIC;

-- Two distinct least-privilege LOGIN roles make the runtime boundary explicit.
-- A disposable CI database should connect as these roles, not SET ROLE from
-- the owner session. Password/authentication setup belongs to the harness.
CREATE ROLE snarg_runtime_a LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
CREATE ROLE snarg_runtime_b LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
GRANT USAGE ON SCHEMA snarg_identity TO snarg_runtime_a, snarg_runtime_b;
GRANT EXECUTE ON FUNCTION snarg_identity.issue_challenge() TO snarg_runtime_a, snarg_runtime_b;
GRANT EXECUTE ON FUNCTION snarg_identity.verify_assertion(bytea, bytea) TO snarg_runtime_a, snarg_runtime_b;
GRANT EXECUTE ON FUNCTION snarg_identity.current_tenant_id() TO snarg_runtime_a, snarg_runtime_b;
GRANT SELECT, INSERT, UPDATE, DELETE ON snarg_identity.tenant_records TO snarg_runtime_a, snarg_runtime_b;

-- Never grant runtime roles access to trusted_keys, challenges or bindings.
-- Provision trust anchors as an administrative action. Keep signing private
-- keys outside the database; the harness may use disposable test keys only.

COMMIT;
