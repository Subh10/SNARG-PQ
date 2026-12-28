-- Transaction-bound verified identity evidence for the canonical tenant authority.
-- The row is visible only inside the verifying top-level transaction and is
-- deleted by a deferred trigger at commit. Rollback removes it automatically.
-- No runtime grants are made by this migration.

SET LOCAL ROLE snarg_identity_owner;

CREATE TABLE snarg_identity.verified_tenant_assertion_bindings (
    backend_pid integer NOT NULL CHECK (backend_pid > 0),
    transaction_id xid8 NOT NULL,
    consumed_challenge_id bigint NOT NULL UNIQUE
        REFERENCES snarg_identity.tenant_assertion_challenges(challenge_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    tenant_id text COLLATE "C" NOT NULL
        CHECK (octet_length(tenant_id) BETWEEN 1 AND 128),
    subject_id text COLLATE "C" NOT NULL
        CHECK (octet_length(subject_id) BETWEEN 1 AND 256),
    actor_type smallint NOT NULL CHECK (actor_type BETWEEN 1 AND 3),
    issuer text COLLATE "C" NOT NULL
        CHECK (octet_length(issuer) BETWEEN 1 AND 128),
    audience text COLLATE "C" NOT NULL
        CHECK (octet_length(audience) BETWEEN 1 AND 128),
    operation_scope text COLLATE "C" NOT NULL
        CHECK (octet_length(operation_scope) BETWEEN 1 AND 128),
    membership_version text NOT NULL
        CHECK (membership_version ~ '^(0|[1-9][0-9]*)$'),
    trust_anchor_id bigint NOT NULL CHECK (trust_anchor_id > 0),
    trust_anchor_record_version bigint NOT NULL
        CHECK (trust_anchor_record_version > 0),
    assertion_decision_id bytea NOT NULL
        CHECK (octet_length(assertion_decision_id) = 16),
    nonce_sha256 bytea NOT NULL CHECK (octet_length(nonce_sha256) = 32),
    verified_at timestamptz NOT NULL,
    PRIMARY KEY (backend_pid, transaction_id)
);

COMMENT ON TABLE snarg_identity.verified_tenant_assertion_bindings IS
    'Private identity evidence available only to the matching backend and top-level transaction; deleted automatically at commit.';
COMMENT ON COLUMN snarg_identity.verified_tenant_assertion_bindings.transaction_id IS
    'Database-derived xid8. This binding cannot authorize a later transaction or a different backend.';

CREATE FUNCTION snarg_identity.clear_verified_tenant_assertion_binding_at_commit()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $fn$
BEGIN
    DELETE FROM snarg_identity.verified_tenant_assertion_bindings
     WHERE backend_pid = NEW.backend_pid
       AND transaction_id = NEW.transaction_id;
    RETURN NULL;
END
$fn$;

CREATE CONSTRAINT TRIGGER verified_tenant_assertion_binding_clear_at_commit
    AFTER INSERT ON snarg_identity.verified_tenant_assertion_bindings
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION snarg_identity.clear_verified_tenant_assertion_binding_at_commit();

-- The wrapper calls the existing exact-byte verifier and persists the binding
-- only after signature verification and challenge consumption have succeeded.
-- If insertion fails, PostgreSQL rolls back challenge consumption as well.
CREATE FUNCTION snarg_identity.verify_and_bind_tenant_assertion_v1(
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
SET search_path = pg_catalog, snarg_identity
AS $fn$
DECLARE
    v_verified record;
BEGIN
    SELECT v.*
      INTO STRICT v_verified
      FROM snarg_identity.verify_and_consume_tenant_assertion_v1(
          p_payload,
          p_signature,
          p_expected_tenant_id,
          p_expected_subject_id,
          p_expected_actor_type,
          p_expected_issuer,
          p_expected_audience,
          p_expected_operation_scope
      ) AS v;

    INSERT INTO snarg_identity.verified_tenant_assertion_bindings (
        backend_pid,
        transaction_id,
        consumed_challenge_id,
        tenant_id,
        subject_id,
        actor_type,
        issuer,
        audience,
        operation_scope,
        membership_version,
        trust_anchor_id,
        trust_anchor_record_version,
        assertion_decision_id,
        nonce_sha256,
        verified_at
    )
    VALUES (
        pg_backend_pid(),
        pg_current_xact_id(),
        v_verified.consumed_challenge_id,
        v_verified.tenant_id,
        v_verified.subject_id,
        v_verified.actor_type,
        p_expected_issuer,
        p_expected_audience,
        p_expected_operation_scope,
        v_verified.membership_version,
        v_verified.trust_anchor_id,
        v_verified.trust_anchor_record_version,
        v_verified.decision_id,
        v_verified.nonce_sha256,
        v_verified.verified_at
    );

    RETURN QUERY SELECT
        v_verified.consumed_challenge_id,
        v_verified.trust_anchor_id,
        v_verified.trust_anchor_record_version,
        v_verified.tenant_id,
        v_verified.subject_id,
        v_verified.actor_type,
        v_verified.membership_version,
        v_verified.decision_id,
        v_verified.nonce_sha256,
        v_verified.verified_at;
END
$fn$;

REVOKE ALL ON snarg_identity.verified_tenant_assertion_bindings FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_identity.clear_verified_tenant_assertion_binding_at_commit() FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_identity.verify_and_bind_tenant_assertion_v1(
    bytea, bytea, text, text, smallint, text, text, text
) FROM PUBLIC;

-- The authority owner can read only the verifier-created binding. It cannot
-- write identity state, inspect challenge material, or execute verifier helpers.
GRANT USAGE ON SCHEMA snarg_identity TO snarg_control_owner;
GRANT SELECT ON snarg_identity.verified_tenant_assertion_bindings
    TO snarg_control_owner;

RESET ROLE;
