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

CREATE FUNCTION snarg_identity.verify_assertion(p_assertion bytea, p_signature bytea)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $$
DECLARE
    v_text text;
    v_claims jsonb;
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

    v_text := convert_from(p_assertion, 'UTF8');
    v_claims := v_text::jsonb;

    -- Require the exact JSONB textual representation to reject whitespace
    -- variants, duplicate-key ambiguity and alternate encodings.
    IF convert_to(v_claims::text, 'UTF8') <> p_assertion THEN
        RETURN false;
    END IF;

    IF jsonb_typeof(v_claims) <> 'object'
       OR (SELECT count(*) FROM jsonb_object_keys(v_claims)) <> 12
       OR EXISTS (
           SELECT 1
             FROM jsonb_each(v_claims) AS claim(name, value)
            WHERE jsonb_typeof(claim.value) <> 'string'
       )
       OR v_claims->>'version' <> '1'
       OR v_claims->>'audience' <> 'snarg-pq-postgresql'
       OR length(coalesce(v_claims->>'tenant_id', '')) NOT BETWEEN 1 AND 128
       OR length(coalesce(v_claims->>'subject_id', '')) NOT BETWEEN 1 AND 256
       OR coalesce(v_claims->>'actor_type', '') NOT IN ('human', 'service', 'worker')
       OR length(coalesce(v_claims->>'issuer', '')) NOT BETWEEN 1 AND 128
       OR length(coalesce(v_claims->>'key_id', '')) NOT BETWEEN 1 AND 64 THEN
        RETURN false;
    END IF;

    IF (v_claims->>'issued_at') !~ '^[0-9]{1,12}$'
       OR (v_claims->>'expires_at') !~ '^[0-9]{1,12}$'
       OR (v_claims->>'backend_pid') !~ '^[0-9]{1,10}$'
       OR (v_claims->>'transaction_id') !~ '^[0-9]{1,20}$'
       OR (v_claims->>'nonce') !~ '^[0-9a-f]{64}$' THEN
        RETURN false;
    END IF;

    IF (v_claims->>'issued_at')::bigint > v_now + 30
       OR (v_claims->>'expires_at')::bigint < v_now
       OR (v_claims->>'expires_at')::bigint <= (v_claims->>'issued_at')::bigint
       OR (v_claims->>'expires_at')::bigint - (v_claims->>'issued_at')::bigint > 120 THEN
        RETURN false;
    END IF;

    v_pid := pg_backend_pid();
    v_xid := pg_current_xact_id()::text;
    v_nonce := decode(v_claims->>'nonce', 'hex');

    IF (v_claims->>'backend_pid')::integer <> v_pid
       OR v_claims->>'transaction_id' <> v_xid THEN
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

    IF NOT pgsodium.crypto_sign_verify_detached(
        p_signature, p_assertion, v_key.public_key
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
        backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer
    ) VALUES (
        v_pid, v_xid, v_claims->>'tenant_id', v_claims->>'subject_id',
        v_claims->>'actor_type', v_claims->>'issuer'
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
