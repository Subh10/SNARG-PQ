-- Preparatory trust-anchor registry and resolver primitives.
-- TEST FIXTURE ONLY: this is not a production migration or runtime API grant.
-- Registration/revocation actor ceremony and audit/outbox integration remain gated.

SET LOCAL ROLE snarg_control_owner;

CREATE TABLE snarg_control.trust_anchor_scopes (
    issuer text COLLATE "C" NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 128),
    key_id text COLLATE "C" NOT NULL CHECK (octet_length(key_id) BETWEEN 1 AND 64),
    audience text COLLATE "C" NOT NULL CHECK (octet_length(audience) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (issuer, key_id, audience),
    CHECK (key_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$')
);

CREATE SEQUENCE snarg_control.trust_anchor_record_version_seq
    AS bigint START WITH 1 INCREMENT BY 1 NO CYCLE;

CREATE TABLE snarg_control.trust_anchor_revisions (
    trust_anchor_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    issuer text COLLATE "C" NOT NULL,
    key_id text COLLATE "C" NOT NULL,
    audience text COLLATE "C" NOT NULL,
    record_version bigint NOT NULL DEFAULT nextval('snarg_control.trust_anchor_record_version_seq'),
    signature_algorithm smallint NOT NULL CHECK (signature_algorithm = 1),
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    valid_from timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    lifecycle_state text NOT NULL DEFAULT 'active'
        CHECK (lifecycle_state IN ('active', 'revoked', 'retired')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_by_issuer text COLLATE "C" NOT NULL CHECK (octet_length(created_by_issuer) BETWEEN 1 AND 128),
    created_by_subject text COLLATE "C" NOT NULL CHECK (octet_length(created_by_subject) BETWEEN 1 AND 128),
    lifecycle_changed_at timestamptz,
    lifecycle_changed_by_issuer text COLLATE "C",
    lifecycle_changed_by_subject text COLLATE "C",
    lifecycle_reason_code text,
    FOREIGN KEY (issuer, key_id, audience)
        REFERENCES snarg_control.trust_anchor_scopes(issuer, key_id, audience)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    UNIQUE (issuer, key_id, audience, record_version),
    CHECK (record_version > 0),
    CHECK (valid_until > valid_from),
    CHECK (
        (lifecycle_state = 'active'
         AND lifecycle_changed_at IS NULL
         AND lifecycle_changed_by_issuer IS NULL
         AND lifecycle_changed_by_subject IS NULL
         AND lifecycle_reason_code IS NULL)
        OR
        (lifecycle_state IN ('revoked', 'retired')
         AND lifecycle_changed_at IS NOT NULL
         AND lifecycle_changed_by_issuer IS NOT NULL
         AND lifecycle_changed_by_subject IS NOT NULL
         AND lifecycle_reason_code IS NOT NULL)
    )
);

CREATE INDEX trust_anchor_resolver_idx
    ON snarg_control.trust_anchor_revisions
       (issuer, key_id, audience, lifecycle_state, valid_from, valid_until, record_version);

COMMENT ON TABLE snarg_control.trust_anchor_revisions IS
    'Test-fixture immutable trust-anchor revisions; resolver primitive only, not production identity authority.';

CREATE FUNCTION snarg_control.guard_trust_anchor_scope()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $fn$
BEGIN
    RAISE EXCEPTION 'trust-anchor scope rows are permanent'
        USING ERRCODE = '55000';
END
$fn$;

CREATE TRIGGER trust_anchor_scope_permanent
    BEFORE UPDATE OR DELETE ON snarg_control.trust_anchor_scopes
    FOR EACH ROW EXECUTE FUNCTION snarg_control.guard_trust_anchor_scope();
CREATE TRIGGER trust_anchor_scope_no_truncate
    BEFORE TRUNCATE ON snarg_control.trust_anchor_scopes
    FOR EACH STATEMENT EXECUTE FUNCTION snarg_control.guard_trust_anchor_scope();

CREATE FUNCTION snarg_control.guard_trust_anchor_revision()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $fn$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'trust-anchor revisions are retained'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.trust_anchor_id IS DISTINCT FROM OLD.trust_anchor_id
       OR NEW.issuer IS DISTINCT FROM OLD.issuer
       OR NEW.key_id IS DISTINCT FROM OLD.key_id
       OR NEW.audience IS DISTINCT FROM OLD.audience
       OR NEW.record_version IS DISTINCT FROM OLD.record_version
       OR NEW.signature_algorithm IS DISTINCT FROM OLD.signature_algorithm
       OR NEW.public_key IS DISTINCT FROM OLD.public_key
       OR NEW.valid_from IS DISTINCT FROM OLD.valid_from
       OR NEW.valid_until IS DISTINCT FROM OLD.valid_until
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.created_by_issuer IS DISTINCT FROM OLD.created_by_issuer
       OR NEW.created_by_subject IS DISTINCT FROM OLD.created_by_subject
       OR OLD.lifecycle_state <> 'active'
       OR NEW.lifecycle_state NOT IN ('revoked', 'retired')
       OR NEW.lifecycle_changed_at IS NULL
       OR NEW.lifecycle_changed_by_issuer IS NULL
       OR NEW.lifecycle_changed_by_subject IS NULL
       OR NEW.lifecycle_reason_code IS NULL THEN
        RAISE EXCEPTION 'trust-anchor revision permits only one attributed terminal lifecycle transition'
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$fn$;

CREATE TRIGGER trust_anchor_revision_immutable
    BEFORE UPDATE OR DELETE ON snarg_control.trust_anchor_revisions
    FOR EACH ROW EXECUTE FUNCTION snarg_control.guard_trust_anchor_revision();
CREATE TRIGGER trust_anchor_revision_no_truncate
    BEFORE TRUNCATE ON snarg_control.trust_anchor_revisions
    FOR EACH STATEMENT EXECUTE FUNCTION snarg_control.guard_trust_anchor_scope();

-- Serialize registration for one exact scope against both other registrations
-- and trusted resolution. A permanent scope row is the lock target.
CREATE FUNCTION snarg_control.guard_trust_anchor_registration()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $fn$
DECLARE
    v_scope snarg_control.trust_anchor_scopes%ROWTYPE;
BEGIN
    SELECT s.* INTO v_scope
      FROM snarg_control.trust_anchor_scopes s
     WHERE s.issuer = NEW.issuer AND s.key_id = NEW.key_id AND s.audience = NEW.audience
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'trust-anchor scope must be created before revision'
            USING ERRCODE = '23503';
    END IF;

    IF NEW.lifecycle_state <> 'active' THEN
        RAISE EXCEPTION 'new trust-anchor revisions must start active'
            USING ERRCODE = '22023';
    END IF;

    IF EXISTS (
        SELECT 1 FROM snarg_control.trust_anchor_revisions r
         WHERE r.issuer = NEW.issuer AND r.key_id = NEW.key_id
           AND r.audience = NEW.audience
           AND r.lifecycle_state = 'active'
           AND tstzrange(r.valid_from, r.valid_until, '[)')
               && tstzrange(NEW.valid_from, NEW.valid_until, '[)')
    ) THEN
        RAISE EXCEPTION 'overlapping active validity intervals for exact trust-anchor scope'
            USING ERRCODE = '23P01';
    END IF;
    RETURN NEW;
END
$fn$;

CREATE TRIGGER trust_anchor_registration_scope_lock
    BEFORE INSERT ON snarg_control.trust_anchor_revisions
    FOR EACH ROW EXECUTE FUNCTION snarg_control.guard_trust_anchor_registration();

-- Resolves exactly one active revision for an exact byte scope. The scope
-- FOR SHARE lock conflicts with registration's FOR UPDATE and remains held
-- until the caller's top-level transaction ends. Matching revisions are
-- locked in ascending version order before eligibility is evaluated.
CREATE FUNCTION snarg_control.resolve_trusted_tenant_assertion_anchor(
    p_issuer text, p_key_id text, p_audience text
)
RETURNS TABLE (
    trust_anchor_id bigint,
    record_version bigint,
    signature_algorithm smallint,
    public_key bytea,
    verification_instant timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control
AS $fn$
DECLARE
    v_scope snarg_control.trust_anchor_scopes%ROWTYPE;
    v_now timestamptz;
    v_count bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'trusted-anchor resolution requires READ COMMITTED isolation'
            USING ERRCODE = '25001';
    END IF;
    IF p_issuer IS NULL OR p_key_id IS NULL OR p_audience IS NULL THEN
        RAISE EXCEPTION 'issuer, key ID, and audience are required'
            USING ERRCODE = '22023';
    END IF;

    SELECT s.* INTO v_scope
      FROM snarg_control.trust_anchor_scopes s
     WHERE s.issuer = p_issuer AND s.key_id = p_key_id AND s.audience = p_audience
     FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'trusted anchor scope is not registered'
            USING ERRCODE = 'P0002';
    END IF;

    PERFORM r.trust_anchor_id
      FROM snarg_control.trust_anchor_revisions r
     WHERE r.issuer = p_issuer AND r.key_id = p_key_id AND r.audience = p_audience
     ORDER BY r.record_version
     FOR SHARE;

    v_now := clock_timestamp();

    SELECT count(*) INTO v_count
      FROM snarg_control.trust_anchor_revisions r
     WHERE r.issuer = p_issuer AND r.key_id = p_key_id AND r.audience = p_audience
       AND r.lifecycle_state = 'active'
       AND r.valid_from <= v_now AND v_now < r.valid_until;

    IF v_count = 0 THEN
        RAISE EXCEPTION 'no eligible trusted anchor revision'
            USING ERRCODE = 'P0002';
    ELSIF v_count <> 1 THEN
        RAISE EXCEPTION 'ambiguous trusted anchor revisions'
            USING ERRCODE = '21000';
    END IF;

    RETURN QUERY
    SELECT r.trust_anchor_id, r.record_version, r.signature_algorithm, r.public_key, v_now
      FROM snarg_control.trust_anchor_revisions r
     WHERE r.issuer = p_issuer AND r.key_id = p_key_id AND r.audience = p_audience
       AND r.lifecycle_state = 'active'
       AND r.valid_from <= v_now AND v_now < r.valid_until;
END
$fn$;

REVOKE ALL ON snarg_control.trust_anchor_scopes FROM PUBLIC;
REVOKE ALL ON snarg_control.trust_anchor_revisions FROM PUBLIC;
REVOKE ALL ON SEQUENCE snarg_control.trust_anchor_record_version_seq FROM PUBLIC;
REVOKE ALL ON SEQUENCE snarg_control.trust_anchor_revisions_trust_anchor_id_seq FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_control.guard_trust_anchor_scope() FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_control.guard_trust_anchor_revision() FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_control.guard_trust_anchor_registration() FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_control.resolve_trusted_tenant_assertion_anchor(text, text, text) FROM PUBLIC;

RESET ROLE;
