-- Monotonic, non-reusable verifier-profile version reservations.
-- Reservations are committed independently of profile registration. A failed
-- registration burns the reserved version; gaps are intentional.
BEGIN;

CREATE TABLE aegis_authority.workload_verifier_profile_counters (
    tenant_id text NOT NULL,
    profile_id text NOT NULL CHECK (length(profile_id) BETWEEN 1 AND 200),
    highest_version bigint NOT NULL DEFAULT 0 CHECK (highest_version >= 0),
    PRIMARY KEY (tenant_id, profile_id)
);

CREATE TABLE aegis_authority.workload_verifier_profile_version_reservations (
    tenant_id text NOT NULL,
    profile_id text NOT NULL CHECK (length(profile_id) BETWEEN 1 AND 200),
    profile_version bigint NOT NULL CHECK (profile_version > 0),
    reservation_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    issuer_id text NOT NULL,
    environment text NOT NULL,
    trust_anchor_sha256 bytea NOT NULL CHECK (octet_length(trust_anchor_sha256) = 32),
    not_before timestamptz NOT NULL,
    not_after timestamptz NOT NULL,
    created_by text NOT NULL,
    reason_code text NOT NULL CHECK (length(reason_code) BETWEEN 1 AND 200),
    status text NOT NULL CHECK (status IN ('reserved', 'consumed', 'abandoned')),
    reserved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    consumed_at timestamptz,
    PRIMARY KEY (tenant_id, profile_id, profile_version),
    UNIQUE (tenant_id, profile_id, profile_version, reservation_id),
    FOREIGN KEY (tenant_id, issuer_id, environment)
        REFERENCES aegis_authority.workload_trust_issuers
            (tenant_id, issuer_id, environment)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, environment, trust_anchor_sha256)
        REFERENCES aegis_authority.workload_trust_issuers
            (tenant_id, environment, certificate_fingerprint)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (not_after > not_before),
    CHECK ((status = 'consumed') = (consumed_at IS NOT NULL))
);

CREATE TABLE aegis_authority.workload_verifier_profile_reservation_events (
    tenant_id text NOT NULL,
    event_id uuid NOT NULL DEFAULT gen_random_uuid(),
    reservation_id uuid NOT NULL,
    profile_id text NOT NULL,
    profile_version bigint NOT NULL,
    event_type text NOT NULL CHECK (event_type IN (
        'reserved', 'consumed', 'abandoned', 'migration_backfill'
    )),
    actor_subject_id text NOT NULL,
    reason_code text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, event_id),
    FOREIGN KEY (tenant_id, profile_id, profile_version)
        REFERENCES aegis_authority.workload_verifier_profile_version_reservations
            (tenant_id, profile_id, profile_version)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE INDEX verifier_profile_reservation_event_lookup_idx
    ON aegis_authority.workload_verifier_profile_reservation_events
       (tenant_id, profile_id, profile_version, occurred_at DESC);

CREATE TRIGGER verifier_profile_reservation_events_no_mutation
    BEFORE UPDATE OR DELETE
    ON aegis_authority.workload_verifier_profile_reservation_events
    FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_audit_mutation();

-- Backfill every existing profile as a permanently consumed historical version.
-- The migration fails closed on any inconsistent duplicate/history condition.
ALTER TABLE aegis_authority.workload_verifier_profiles
    ADD COLUMN version_reservation_id uuid;

-- The existing lifecycle trigger correctly protects immutable profile fields.
-- Temporarily disable it only while adding the migration-owned reservation ID
-- to historical rows; the entire migration is transactional.
ALTER TABLE aegis_authority.workload_verifier_profiles
    DISABLE TRIGGER workload_verifier_profile_immutable_config;

UPDATE aegis_authority.workload_verifier_profiles
SET version_reservation_id = gen_random_uuid()
WHERE version_reservation_id IS NULL;

ALTER TABLE aegis_authority.workload_verifier_profiles
    ENABLE TRIGGER workload_verifier_profile_immutable_config;

CREATE OR REPLACE FUNCTION aegis_authority.enforce_verifier_profile_immutability()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.profile_id IS DISTINCT FROM OLD.profile_id
       OR NEW.profile_version IS DISTINCT FROM OLD.profile_version
       OR NEW.version_reservation_id IS DISTINCT FROM OLD.version_reservation_id
       OR NEW.issuer_id IS DISTINCT FROM OLD.issuer_id
       OR NEW.environment IS DISTINCT FROM OLD.environment
       OR NEW.trust_anchor_sha256 IS DISTINCT FROM OLD.trust_anchor_sha256
       OR NEW.not_before IS DISTINCT FROM OLD.not_before
       OR NEW.not_after IS DISTINCT FROM OLD.not_after
       OR NEW.created_by IS DISTINCT FROM OLD.created_by
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'verifier profile identity and trust configuration are immutable'
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.status IS DISTINCT FROM OLD.status THEN
        IF NOT (
            (OLD.status = 'pending' AND NEW.status IN ('active', 'disabled', 'revoked'))
            OR (OLD.status = 'active' AND NEW.status IN ('disabled', 'revoked'))
            OR (OLD.status = 'disabled' AND NEW.status = 'revoked')
        ) THEN
            RAISE EXCEPTION 'invalid verifier profile lifecycle transition: % -> %',
                OLD.status, NEW.status
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    IF NEW.row_version <> OLD.row_version + 1 THEN
        RAISE EXCEPTION 'verifier profile row_version must increase by exactly one'
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.updated_at <= OLD.updated_at THEN
        RAISE EXCEPTION 'verifier profile updated_at must advance'
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$;

INSERT INTO aegis_authority.workload_verifier_profile_version_reservations (
    tenant_id, profile_id, profile_version, reservation_id, issuer_id,
    environment, trust_anchor_sha256, not_before, not_after, created_by,
    reason_code, status, reserved_at, consumed_at
)
SELECT tenant_id, profile_id, profile_version, version_reservation_id,
       issuer_id, environment, trust_anchor_sha256, not_before, not_after,
       created_by, 'migration_backfill', 'consumed', created_at, created_at
FROM aegis_authority.workload_verifier_profiles;

INSERT INTO aegis_authority.workload_verifier_profile_counters (
    tenant_id, profile_id, highest_version
)
SELECT tenant_id, profile_id, max(profile_version)
FROM aegis_authority.workload_verifier_profiles
GROUP BY tenant_id, profile_id;

INSERT INTO aegis_authority.workload_verifier_profile_reservation_events (
    tenant_id, reservation_id, profile_id, profile_version,
    event_type, actor_subject_id, reason_code
)
SELECT tenant_id, reservation_id, profile_id, profile_version,
       'migration_backfill', created_by, 'migration_backfill'
FROM aegis_authority.workload_verifier_profile_version_reservations;

ALTER TABLE aegis_authority.workload_verifier_profiles
    ALTER COLUMN version_reservation_id SET NOT NULL,
    ADD CONSTRAINT workload_verifier_profile_reservation_fk
        FOREIGN KEY (tenant_id, profile_id, profile_version, version_reservation_id)
        REFERENCES aegis_authority.workload_verifier_profile_version_reservations
            (tenant_id, profile_id, profile_version, reservation_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    ADD CONSTRAINT workload_verifier_profile_reservation_unique
        UNIQUE (version_reservation_id);

CREATE FUNCTION aegis_authority.guard_verifier_profile_counter()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'verifier profile version counters cannot be deleted';
    END IF;
    IF TG_OP = 'INSERT' AND NEW.highest_version <> 0 THEN
        RAISE EXCEPTION 'verifier profile version counters must start at zero';
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.highest_version <> OLD.highest_version + 1 THEN
        RAISE EXCEPTION 'verifier profile counter must advance by exactly one';
    END IF;
    IF TG_OP = 'UPDATE' AND (
        NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
        OR NEW.profile_id IS DISTINCT FROM OLD.profile_id
    ) THEN
        RAISE EXCEPTION 'verifier profile counter identity is immutable';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER verifier_profile_counter_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON aegis_authority.workload_verifier_profile_counters
    FOR EACH ROW EXECUTE FUNCTION aegis_authority.guard_verifier_profile_counter();

CREATE FUNCTION aegis_authority.guard_verifier_profile_reservation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'verifier profile version reservations cannot be deleted';
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.profile_id IS DISTINCT FROM OLD.profile_id
       OR NEW.profile_version IS DISTINCT FROM OLD.profile_version
       OR NEW.reservation_id IS DISTINCT FROM OLD.reservation_id
       OR NEW.issuer_id IS DISTINCT FROM OLD.issuer_id
       OR NEW.environment IS DISTINCT FROM OLD.environment
       OR NEW.trust_anchor_sha256 IS DISTINCT FROM OLD.trust_anchor_sha256
       OR NEW.not_before IS DISTINCT FROM OLD.not_before
       OR NEW.not_after IS DISTINCT FROM OLD.not_after
       OR NEW.created_by IS DISTINCT FROM OLD.created_by
       OR NEW.reason_code IS DISTINCT FROM OLD.reason_code
       OR NEW.reserved_at IS DISTINCT FROM OLD.reserved_at THEN
        RAISE EXCEPTION 'verifier profile reservation configuration is immutable';
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        IF OLD.status <> 'reserved'
           OR NEW.status NOT IN ('consumed', 'abandoned') THEN
            RAISE EXCEPTION 'invalid verifier profile reservation transition';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER verifier_profile_reservation_guard
    BEFORE UPDATE OR DELETE
    ON aegis_authority.workload_verifier_profile_version_reservations
    FOR EACH ROW EXECUTE FUNCTION aegis_authority.guard_verifier_profile_reservation();

CREATE FUNCTION aegis_authority.reserve_workload_verifier_profile_version(
    p_profile_id text,
    p_issuer_id text,
    p_environment text,
    p_trust_anchor_sha256 bytea,
    p_not_before timestamptz,
    p_not_after timestamptz,
    p_reason_code text
)
RETURNS TABLE(allocated_version bigint, allocated_reservation_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
SET row_security = on
AS $$
DECLARE
    v_tenant_id text := nullif(current_setting('aegis.tenant_id', true), '');
    v_actor text := nullif(current_setting('aegis.actor_subject_id', true), '');
    v_version bigint;
    v_reservation_id uuid;
BEGIN
    IF v_tenant_id IS NULL OR v_actor IS NULL THEN
        RAISE EXCEPTION 'verified tenant and actor context are required';
    END IF;
    IF p_profile_id IS NULL OR length(p_profile_id) NOT BETWEEN 1 AND 200
       OR p_environment IS NULL OR p_environment = ''
       OR p_reason_code IS NULL OR length(p_reason_code) NOT BETWEEN 1 AND 200
       OR p_trust_anchor_sha256 IS NULL OR octet_length(p_trust_anchor_sha256) <> 32
       OR p_not_after <= p_not_before THEN
        RAISE EXCEPTION 'invalid verifier profile reservation input';
    END IF;

    INSERT INTO aegis_authority.workload_verifier_profile_counters (
        tenant_id, profile_id, highest_version
    ) VALUES (v_tenant_id, p_profile_id, 0)
    ON CONFLICT (tenant_id, profile_id) DO NOTHING;

    UPDATE aegis_authority.workload_verifier_profile_counters
       SET highest_version = highest_version + 1
     WHERE tenant_id = v_tenant_id AND profile_id = p_profile_id
     RETURNING highest_version INTO v_version;

    v_reservation_id := gen_random_uuid();

    INSERT INTO aegis_authority.workload_verifier_profile_version_reservations (
        tenant_id, profile_id, profile_version, reservation_id, issuer_id,
        environment, trust_anchor_sha256, not_before, not_after, created_by,
        reason_code, status
    ) VALUES (
        v_tenant_id, p_profile_id, v_version, v_reservation_id, p_issuer_id,
        p_environment, p_trust_anchor_sha256, p_not_before, p_not_after,
        v_actor, p_reason_code, 'reserved'
    );

    INSERT INTO aegis_authority.workload_verifier_profile_reservation_events (
        tenant_id, reservation_id, profile_id, profile_version,
        event_type, actor_subject_id, reason_code
    ) VALUES (
        v_tenant_id, v_reservation_id, p_profile_id, v_version,
        'reserved', v_actor, p_reason_code
    );

    RETURN QUERY SELECT v_version, v_reservation_id;
END;
$$;

REVOKE ALL ON FUNCTION aegis_authority.reserve_workload_verifier_profile_version(
    text, text, text, bytea, timestamptz, timestamptz, text
) FROM PUBLIC;
REVOKE ALL ON aegis_authority.workload_verifier_profile_counters,
    aegis_authority.workload_verifier_profile_version_reservations,
    aegis_authority.workload_verifier_profile_reservation_events FROM PUBLIC;

CREATE FUNCTION aegis_authority.consume_verifier_profile_reservation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
SET row_security = on
AS $$
DECLARE
    v_reservation aegis_authority.workload_verifier_profile_version_reservations%ROWTYPE;
BEGIN
    IF NEW.version_reservation_id IS NULL THEN
        RAISE EXCEPTION 'verifier profile registration requires a version reservation';
    END IF;

    SELECT * INTO v_reservation
      FROM aegis_authority.workload_verifier_profile_version_reservations
     WHERE tenant_id = NEW.tenant_id
       AND profile_id = NEW.profile_id
       AND profile_version = NEW.profile_version
       AND reservation_id = NEW.version_reservation_id
     FOR UPDATE;

    IF NOT FOUND OR v_reservation.status <> 'reserved'
       OR v_reservation.issuer_id IS DISTINCT FROM NEW.issuer_id
       OR v_reservation.environment IS DISTINCT FROM NEW.environment
       OR v_reservation.trust_anchor_sha256 IS DISTINCT FROM NEW.trust_anchor_sha256
       OR v_reservation.not_before IS DISTINCT FROM NEW.not_before
       OR v_reservation.not_after IS DISTINCT FROM NEW.not_after
       OR v_reservation.created_by IS DISTINCT FROM NEW.created_by THEN
        RAISE EXCEPTION 'verifier profile reservation does not match immutable configuration';
    END IF;

    UPDATE aegis_authority.workload_verifier_profile_version_reservations
       SET status = 'consumed', consumed_at = clock_timestamp()
     WHERE tenant_id = NEW.tenant_id
       AND profile_id = NEW.profile_id
       AND profile_version = NEW.profile_version
       AND reservation_id = NEW.version_reservation_id;

    INSERT INTO aegis_authority.workload_verifier_profile_reservation_events (
        tenant_id, reservation_id, profile_id, profile_version,
        event_type, actor_subject_id, reason_code
    ) VALUES (
        NEW.tenant_id, NEW.version_reservation_id, NEW.profile_id,
        NEW.profile_version, 'consumed', NEW.created_by, 'profile_registered'
    );

    RETURN NEW;
END;
$$;

CREATE TRIGGER workload_verifier_profile_requires_reservation
    BEFORE INSERT ON aegis_authority.workload_verifier_profiles
    FOR EACH ROW EXECUTE FUNCTION aegis_authority.consume_verifier_profile_reservation();

ALTER TABLE aegis_authority.workload_verifier_profile_counters ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.workload_verifier_profile_counters FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON aegis_authority.workload_verifier_profile_counters
    USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

ALTER TABLE aegis_authority.workload_verifier_profile_version_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.workload_verifier_profile_version_reservations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON aegis_authority.workload_verifier_profile_version_reservations
    USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

ALTER TABLE aegis_authority.workload_verifier_profile_reservation_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.workload_verifier_profile_reservation_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON aegis_authority.workload_verifier_profile_reservation_events
    USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));
 
-- SECURITY DEFINER routines are owned by a dedicated non-login, non-BYPASSRLS
-- role. FORCE ROW LEVEL SECURITY therefore remains effective inside them.
DO $allocator_role$
DECLARE
    v_role_oid oid;
    v_member record;
    v_granted_role record;
BEGIN
    SELECT oid INTO v_role_oid
      FROM pg_roles
     WHERE rolname = 'aegis_verifier_profile_allocator_owner';

    IF v_role_oid IS NULL THEN
        EXECUTE 'CREATE ROLE aegis_verifier_profile_allocator_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT';
        SELECT oid INTO v_role_oid
          FROM pg_roles
         WHERE rolname = 'aegis_verifier_profile_allocator_owner';
    ELSE
        -- Reconcile pre-existing roles instead of trusting their attributes.
        EXECUTE 'ALTER ROLE aegis_verifier_profile_allocator_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT';
    END IF;

    -- A login or another role must not inherit the object's-owner authority.
    FOR v_member IN
        SELECT member_role.rolname
          FROM pg_auth_members membership
          JOIN pg_roles member_role ON member_role.oid = membership.member
         WHERE membership.roleid = v_role_oid
    LOOP
        EXECUTE format(
            'REVOKE aegis_verifier_profile_allocator_owner FROM %I',
            v_member.rolname
        );
    END LOOP;

    -- The owner role must not itself be able to SET ROLE to a more privileged
    -- role. NOINHERIT alone does not prevent explicit SET ROLE.
    FOR v_granted_role IN
        SELECT granted_role.rolname
          FROM pg_auth_members membership
          JOIN pg_roles granted_role ON granted_role.oid = membership.roleid
         WHERE membership.member = v_role_oid
    LOOP
        EXECUTE format(
            'REVOKE %I FROM aegis_verifier_profile_allocator_owner',
            v_granted_role.rolname
        );
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_roles
         WHERE oid = v_role_oid
           AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit)
    ) THEN
        RAISE EXCEPTION 'allocator owner role has unsafe role attributes';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_auth_members
         WHERE roleid = v_role_oid
    ) THEN
        RAISE EXCEPTION 'allocator owner role is granted to another role';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_auth_members
         WHERE member = v_role_oid
    ) THEN
        RAISE EXCEPTION 'allocator owner role is a member of another role';
    END IF;
END;
$allocator_role$;

GRANT USAGE, CREATE ON SCHEMA aegis_authority TO aegis_verifier_profile_allocator_owner;
ALTER TABLE aegis_authority.workload_verifier_profile_counters
    OWNER TO aegis_verifier_profile_allocator_owner;
ALTER TABLE aegis_authority.workload_verifier_profile_version_reservations
    OWNER TO aegis_verifier_profile_allocator_owner;
ALTER TABLE aegis_authority.workload_verifier_profile_reservation_events
    OWNER TO aegis_verifier_profile_allocator_owner;
ALTER FUNCTION aegis_authority.reserve_workload_verifier_profile_version(
    text, text, text, bytea, timestamptz, timestamptz, text
) OWNER TO aegis_verifier_profile_allocator_owner;
ALTER FUNCTION aegis_authority.consume_verifier_profile_reservation()
    OWNER TO aegis_verifier_profile_allocator_owner;
REVOKE CREATE ON SCHEMA aegis_authority FROM aegis_verifier_profile_allocator_owner;

COMMIT;
