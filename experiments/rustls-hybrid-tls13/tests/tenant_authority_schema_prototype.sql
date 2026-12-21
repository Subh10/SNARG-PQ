-- SNARG-PQ trusted tenant authority schema prototype.
-- DESIGN/TEST ARTIFACT ONLY: not a production migration and not applied by
-- application startup. It is intentionally separate from legacy aegis_authority
-- migrations and from the transaction-bound verifier PoC.
-- Target: PostgreSQL 14+. Run only in a disposable database as a privileged
-- schema-test role. Production rollout requires provider, role, audit, key
-- custody, bootstrap, and independent security review gates.

BEGIN;

DO $roles$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'snarg_control_owner') THEN
        CREATE ROLE snarg_control_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'snarg_identity_verifier_owner') THEN
        CREATE ROLE snarg_identity_verifier_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'snarg_broker_runtime') THEN
        CREATE ROLE snarg_broker_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    END IF;
    -- Separate provisioning-service identity; deliberately receives no table
    -- or function grants until a verified-actor provisioning boundary exists.
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'snarg_provisioning_runtime') THEN
        CREATE ROLE snarg_provisioning_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    END IF;
    -- SECURITY DEFINER owner for the future atomic membership+audit function.
    -- It is separate from both the verifier and the externally assumed runtime.
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'snarg_membership_provisioner_owner') THEN
        CREATE ROLE snarg_membership_provisioner_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    END IF;
END
$roles$;

CREATE SCHEMA snarg_control AUTHORIZATION snarg_control_owner;
REVOKE ALL ON SCHEMA snarg_control FROM PUBLIC;
GRANT USAGE ON SCHEMA snarg_control TO snarg_identity_verifier_owner;
GRANT USAGE ON SCHEMA snarg_control TO snarg_broker_runtime;
GRANT USAGE ON SCHEMA snarg_control TO snarg_membership_provisioner_owner;

SET ROLE snarg_control_owner;

CREATE TABLE snarg_control.tenants (
    tenant_id text PRIMARY KEY CHECK (tenant_id ~ '^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$'),
    display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
    status text NOT NULL CHECK (status IN ('active', 'suspended', 'disabled')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE snarg_control.principals (
    principal_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 512),
    subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 512),
    principal_type text NOT NULL CHECK (principal_type IN ('human', 'service', 'worker')),
    status text NOT NULL CHECK (status IN ('active', 'suspended', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (issuer, subject),
    UNIQUE (principal_id, issuer, subject)
);

CREATE TABLE snarg_control.memberships (
    membership_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id text NOT NULL REFERENCES snarg_control.tenants(tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    principal_id bigint NOT NULL REFERENCES snarg_control.principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    status text NOT NULL CHECK (status IN ('active', 'suspended', 'revoked')),
    not_before timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, membership_id),
    CHECK (expires_at IS NULL OR expires_at > not_before)
);

-- Preserve immutable revoked episodes while allowing an explicitly audited
-- re-provisioning to create a new membership row. Only one non-revoked
-- (active or suspended) episode may exist for a tenant/principal pair.
CREATE UNIQUE INDEX memberships_one_live_episode_uq
    ON snarg_control.memberships (tenant_id, principal_id)
    WHERE status IN ('active', 'suspended');

CREATE INDEX memberships_principal_lookup_idx
    ON snarg_control.memberships (principal_id, tenant_id, status);

CREATE FUNCTION snarg_control.enforce_authority_lifecycle()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $function$
BEGIN
    IF TG_TABLE_NAME = 'tenants' THEN
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
            RAISE EXCEPTION 'tenant identity is immutable' USING ERRCODE = '55000';
        END IF;
        IF OLD.status = 'disabled' AND NEW.status IS DISTINCT FROM OLD.status THEN
            RAISE EXCEPTION 'disabled tenant lifecycle is terminal' USING ERRCODE = '55000';
        END IF;
    ELSIF TG_TABLE_NAME = 'principals' THEN
        IF OLD.status = 'revoked' AND NEW.status IS DISTINCT FROM OLD.status THEN
            RAISE EXCEPTION 'revoked principal lifecycle is terminal' USING ERRCODE = '55000';
        END IF;
    ELSIF TG_TABLE_NAME = 'memberships' THEN
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
           OR NEW.principal_id IS DISTINCT FROM OLD.principal_id THEN
            RAISE EXCEPTION 'membership tenant and principal are immutable' USING ERRCODE = '55000';
        END IF;
        IF OLD.status = 'revoked' AND NEW.status IS DISTINCT FROM OLD.status THEN
            RAISE EXCEPTION 'revoked membership lifecycle is terminal' USING ERRCODE = '55000';
        END IF;
    END IF;
    RETURN NEW;
END
$function$;

CREATE TRIGGER tenant_lifecycle_guard
    BEFORE UPDATE ON snarg_control.tenants
    FOR EACH ROW EXECUTE FUNCTION snarg_control.enforce_authority_lifecycle();
CREATE TRIGGER principal_lifecycle_guard
    BEFORE UPDATE ON snarg_control.principals
    FOR EACH ROW EXECUTE FUNCTION snarg_control.enforce_authority_lifecycle();
CREATE TRIGGER membership_lifecycle_guard
    BEFORE UPDATE ON snarg_control.memberships
    FOR EACH ROW EXECUTE FUNCTION snarg_control.enforce_authority_lifecycle();

REVOKE ALL ON FUNCTION snarg_control.enforce_authority_lifecycle() FROM PUBLIC;

CREATE FUNCTION snarg_control.reject_principal_identity_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $function$
BEGIN
    IF NEW.issuer IS DISTINCT FROM OLD.issuer
       OR NEW.subject IS DISTINCT FROM OLD.subject
       OR NEW.principal_type IS DISTINCT FROM OLD.principal_type THEN
        RAISE EXCEPTION 'principal issuer, subject, and actor class are immutable'
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$function$;
CREATE TRIGGER principal_identity_immutable
    BEFORE UPDATE ON snarg_control.principals
    FOR EACH ROW EXECUTE FUNCTION snarg_control.reject_principal_identity_mutation();

-- Transactional authorization versions. Tenant epochs cover membership and
-- principal lifecycle changes; the global catalogue epoch covers role and
-- permission changes. Decisions snapshot both values while the protected
-- transaction evaluates current authority state.
CREATE TABLE snarg_control.tenant_authority_state (
    tenant_id text PRIMARY KEY REFERENCES snarg_control.tenants(tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    authorization_epoch bigint NOT NULL DEFAULT 1 CHECK (authorization_epoch > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE snarg_control.catalogue_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    catalogue_version bigint NOT NULL DEFAULT 1 CHECK (catalogue_version > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
INSERT INTO snarg_control.catalogue_state(singleton) VALUES (true);

CREATE FUNCTION snarg_control.bump_tenant_authorization_epoch()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control
AS $function$
DECLARE
    v_tenant_id text;
    v_principal_id bigint;
BEGIN
    IF TG_TABLE_NAME = 'tenants' THEN
        IF TG_OP = 'INSERT' THEN
            INSERT INTO snarg_control.tenant_authority_state(tenant_id)
            VALUES (NEW.tenant_id);
            RETURN NEW;
        END IF;
        v_tenant_id := COALESCE(NEW.tenant_id, OLD.tenant_id);
        UPDATE snarg_control.tenant_authority_state
           SET authorization_epoch = authorization_epoch + 1,
               updated_at = clock_timestamp()
         WHERE tenant_id = v_tenant_id;
    ELSIF TG_TABLE_NAME = 'principals' THEN
        v_principal_id := COALESCE(NEW.principal_id, OLD.principal_id);
        UPDATE snarg_control.tenant_authority_state AS s
           SET authorization_epoch = s.authorization_epoch + 1,
               updated_at = clock_timestamp()
         WHERE s.tenant_id IN (
             SELECT m.tenant_id FROM snarg_control.memberships AS m
              WHERE m.principal_id = v_principal_id
         );
    ELSIF TG_TABLE_NAME = 'membership_roles' THEN
        -- An assignment can be moved between tenant-scoped memberships by an
        -- UPDATE. Invalidate both sides of that move, not only NEW.tenant_id.
        IF TG_OP = 'UPDATE' AND OLD.tenant_id IS DISTINCT FROM NEW.tenant_id THEN
            UPDATE snarg_control.tenant_authority_state
               SET authorization_epoch = authorization_epoch + 1,
                   updated_at = clock_timestamp()
             WHERE tenant_id IN (OLD.tenant_id, NEW.tenant_id);
        ELSE
            v_tenant_id := COALESCE(NEW.tenant_id, OLD.tenant_id);
            UPDATE snarg_control.tenant_authority_state
               SET authorization_epoch = authorization_epoch + 1,
                   updated_at = clock_timestamp()
             WHERE tenant_id = v_tenant_id;
        END IF;
    ELSE
        v_tenant_id := COALESCE(NEW.tenant_id, OLD.tenant_id);
        UPDATE snarg_control.tenant_authority_state
           SET authorization_epoch = authorization_epoch + 1,
               updated_at = clock_timestamp()
         WHERE tenant_id = v_tenant_id;
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END
$function$;

CREATE FUNCTION snarg_control.bump_catalogue_version()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control
AS $function$
BEGIN
    UPDATE snarg_control.catalogue_state
       SET catalogue_version = catalogue_version + 1,
           updated_at = clock_timestamp()
     WHERE singleton;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END
$function$;

CREATE TRIGGER tenant_epoch_on_tenant_change
    AFTER INSERT OR UPDATE ON snarg_control.tenants
    FOR EACH ROW EXECUTE FUNCTION snarg_control.bump_tenant_authorization_epoch();
CREATE TRIGGER tenant_epoch_on_principal_change
    AFTER UPDATE OF status ON snarg_control.principals
    FOR EACH ROW EXECUTE FUNCTION snarg_control.bump_tenant_authorization_epoch();
CREATE TRIGGER tenant_epoch_on_membership_change
    AFTER INSERT OR UPDATE OR DELETE ON snarg_control.memberships
    FOR EACH ROW EXECUTE FUNCTION snarg_control.bump_tenant_authorization_epoch();

REVOKE ALL ON FUNCTION snarg_control.reject_principal_identity_mutation() FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_control.bump_tenant_authorization_epoch() FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_control.bump_catalogue_version() FROM PUBLIC;

CREATE FUNCTION snarg_control.reject_authority_audit_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $function$
BEGIN
    RAISE EXCEPTION 'authority audit is append-only' USING ERRCODE = '55000';
END
$function$;

CREATE TABLE snarg_control.authorization_decisions (
    decision_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id text NOT NULL REFERENCES snarg_control.tenants(tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    principal_id bigint REFERENCES snarg_control.principals(principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    membership_id bigint,
    actor_type text NOT NULL CHECK (actor_type IN ('human', 'service', 'worker')),
    resource_key text NOT NULL CHECK (length(resource_key) BETWEEN 1 AND 128),
    action_key text NOT NULL CHECK (length(action_key) BETWEEN 1 AND 128),
    allowed boolean NOT NULL,
    reason_code text NOT NULL CHECK (length(reason_code) BETWEEN 1 AND 128),
    authorization_epoch bigint NOT NULL CHECK (authorization_epoch > 0),
    catalogue_version bigint NOT NULL CHECK (catalogue_version > 0),
    correlation_id text NOT NULL CHECK (length(correlation_id) BETWEEN 1 AND 160),
    transaction_id text NOT NULL CHECK (length(transaction_id) BETWEEN 1 AND 128),
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (tenant_id, membership_id)
        REFERENCES snarg_control.memberships(tenant_id, membership_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);
CREATE INDEX authorization_decisions_tenant_time_idx
    ON snarg_control.authorization_decisions(tenant_id, decided_at DESC, decision_id DESC);
CREATE TRIGGER authorization_decisions_no_row_mutation
    BEFORE UPDATE OR DELETE ON snarg_control.authorization_decisions
    FOR EACH ROW EXECUTE FUNCTION snarg_control.reject_authority_audit_mutation();
CREATE TRIGGER authorization_decisions_no_truncate
    BEFORE TRUNCATE ON snarg_control.authorization_decisions
    FOR EACH STATEMENT EXECUTE FUNCTION snarg_control.reject_authority_audit_mutation();

CREATE TABLE snarg_control.roles (
    role_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    role_key text NOT NULL UNIQUE CHECK (role_key ~ '^[a-z][a-z0-9_.:-]{0,95}$'),
    status text NOT NULL CHECK (status IN ('active', 'inactive')),
    catalog_version integer NOT NULL CHECK (catalog_version > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE snarg_control.permissions (
    permission_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    resource_key text NOT NULL CHECK (resource_key ~ '^[a-z][a-z0-9_.:-]{0,127}$'),
    action_key text NOT NULL CHECK (action_key ~ '^[a-z][a-z0-9_.:-]{0,127}$'),
    status text NOT NULL CHECK (status IN ('active', 'inactive')),
    catalog_version integer NOT NULL CHECK (catalog_version > 0),
    UNIQUE (resource_key, action_key)
);

-- Exact administrative capability required by the future membership
-- provisioning operation. This catalogue entry alone grants no principal access.
INSERT INTO snarg_control.permissions (resource_key, action_key, status, catalog_version)
VALUES ('tenant.memberships', 'provision', 'active', 1)
ON CONFLICT (resource_key, action_key) DO NOTHING;

CREATE TABLE snarg_control.membership_roles (
    tenant_id text NOT NULL,
    membership_id bigint NOT NULL,
    role_id bigint NOT NULL REFERENCES snarg_control.roles(role_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    granted_by text NOT NULL CHECK (length(granted_by) BETWEEN 1 AND 512),
    PRIMARY KEY (tenant_id, membership_id, role_id),
    FOREIGN KEY (tenant_id, membership_id)
        REFERENCES snarg_control.memberships(tenant_id, membership_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TABLE snarg_control.role_permissions (
    role_id bigint NOT NULL REFERENCES snarg_control.roles(role_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    permission_id bigint NOT NULL REFERENCES snarg_control.permissions(permission_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TRIGGER tenant_epoch_on_membership_role_change
    AFTER INSERT OR UPDATE OR DELETE ON snarg_control.membership_roles
    FOR EACH ROW EXECUTE FUNCTION snarg_control.bump_tenant_authorization_epoch();
CREATE TRIGGER catalogue_version_on_role_change
    AFTER INSERT OR UPDATE OR DELETE ON snarg_control.roles
    FOR EACH ROW EXECUTE FUNCTION snarg_control.bump_catalogue_version();
CREATE TRIGGER catalogue_version_on_permission_change
    AFTER INSERT OR UPDATE OR DELETE ON snarg_control.permissions
    FOR EACH ROW EXECUTE FUNCTION snarg_control.bump_catalogue_version();
CREATE TRIGGER catalogue_version_on_role_permission_change
    AFTER INSERT OR UPDATE OR DELETE ON snarg_control.role_permissions
    FOR EACH ROW EXECUTE FUNCTION snarg_control.bump_catalogue_version();
CREATE TABLE snarg_control.authority_audit (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id text REFERENCES snarg_control.tenants(tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    actor_issuer text NOT NULL,
    actor_subject text NOT NULL,
    event_type text NOT NULL CHECK (length(event_type) BETWEEN 1 AND 128),
    target_type text NOT NULL CHECK (length(target_type) BETWEEN 1 AND 128),
    target_id text NOT NULL CHECK (length(target_id) BETWEEN 1 AND 256),
    decision text NOT NULL CHECK (decision IN ('allow', 'deny', 'change')),
    reason_code text NOT NULL CHECK (length(reason_code) BETWEEN 1 AND 128),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    correlation_id text NOT NULL CHECK (length(correlation_id) BETWEEN 1 AND 128),
    details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object')
);

CREATE INDEX authority_audit_tenant_time_idx
    ON snarg_control.authority_audit (tenant_id, occurred_at DESC, event_id DESC);

CREATE TRIGGER authority_audit_no_row_mutation
    BEFORE UPDATE OR DELETE ON snarg_control.authority_audit
    FOR EACH ROW EXECUTE FUNCTION snarg_control.reject_authority_audit_mutation();

CREATE TRIGGER authority_audit_no_truncate
    BEFORE TRUNCATE ON snarg_control.authority_audit
    FOR EACH STATEMENT EXECUTE FUNCTION snarg_control.reject_authority_audit_mutation();

-- A transactional outbox mirrors each audit event in the same transaction.
-- It is an internal staging table only: no runtime/exporter access is granted
-- until a separately authenticated, leased export boundary is implemented.
CREATE TABLE snarg_control.authority_audit_outbox (
    event_id bigint PRIMARY KEY
        REFERENCES snarg_control.authority_audit(event_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    tenant_id text,
    occurred_at timestamptz NOT NULL,
    event_type text NOT NULL,
    event_payload jsonb NOT NULL CHECK (jsonb_typeof(event_payload) = 'object'),
    queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    exported_at timestamptz,
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_error_code text,
    CHECK (exported_at IS NULL OR exported_at >= queued_at)
);
CREATE INDEX authority_audit_outbox_pending_idx
    ON snarg_control.authority_audit_outbox (queued_at, event_id)
    WHERE exported_at IS NULL;

CREATE FUNCTION snarg_control.enqueue_authority_audit_outbox()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control
AS $function$
BEGIN
    INSERT INTO snarg_control.authority_audit_outbox (
        event_id, tenant_id, occurred_at, event_type, event_payload
    ) VALUES (
        NEW.event_id,
        NEW.tenant_id,
        NEW.occurred_at,
        NEW.event_type,
        jsonb_build_object(
            'event_id', NEW.event_id,
            'tenant_id', NEW.tenant_id,
            'actor_issuer', NEW.actor_issuer,
            'actor_subject', NEW.actor_subject,
            'event_type', NEW.event_type,
            'target_type', NEW.target_type,
            'target_id', NEW.target_id,
            'decision', NEW.decision,
            'reason_code', NEW.reason_code,
            'occurred_at', NEW.occurred_at,
            'correlation_id', NEW.correlation_id,
            'details', NEW.details
        )
    );
    RETURN NEW;
END
$function$;
ALTER FUNCTION snarg_control.enqueue_authority_audit_outbox()
    OWNER TO snarg_control_owner;
REVOKE ALL ON FUNCTION snarg_control.enqueue_authority_audit_outbox() FROM PUBLIC;

CREATE TRIGGER authority_audit_enqueue_outbox
    AFTER INSERT ON snarg_control.authority_audit
    FOR EACH ROW EXECUTE FUNCTION snarg_control.enqueue_authority_audit_outbox();

RESET ROLE;

-- The verifier owner can read the minimum authority catalogue. The broker
-- runtime role is deliberately denied the authorization function until the
-- function derives issuer/subject/tenant from a verified transaction-bound
-- identity context. Caller-supplied identity parameters are not authentication.
GRANT SELECT ON snarg_control.tenants, snarg_control.principals,
    snarg_control.memberships, snarg_control.roles,
    snarg_control.permissions, snarg_control.membership_roles,
    snarg_control.role_permissions
TO snarg_identity_verifier_owner;
GRANT SELECT ON snarg_control.tenant_authority_state, snarg_control.catalogue_state,
    snarg_control.authorization_decisions TO snarg_identity_verifier_owner;
GRANT INSERT ON snarg_control.authorization_decisions TO snarg_identity_verifier_owner;
GRANT USAGE, SELECT ON SEQUENCE snarg_control.authorization_decisions_decision_id_seq
    TO snarg_identity_verifier_owner;


-- Narrow authority-schema privileges for the future SECURITY DEFINER
-- membership provisioning function. Verified-identity access is granted only
-- by the later transaction-bound bridge, after snarg_identity exists.
-- The owner receives no login, role membership, UPDATE, DELETE, or TRUNCATE.
GRANT SELECT ON snarg_control.tenants, snarg_control.principals,
    snarg_control.memberships, snarg_control.roles,
    snarg_control.permissions, snarg_control.membership_roles,
    snarg_control.role_permissions, snarg_control.tenant_authority_state,
    snarg_control.catalogue_state
TO snarg_membership_provisioner_owner;
GRANT INSERT ON snarg_control.memberships,
    snarg_control.authority_audit TO snarg_membership_provisioner_owner;
GRANT USAGE, SELECT ON SEQUENCE snarg_control.memberships_membership_id_seq,
    snarg_control.authority_audit_event_id_seq
TO snarg_membership_provisioner_owner;

CREATE FUNCTION snarg_control.authorize_operation(
    p_issuer text,
    p_subject text,
    p_actor_type text,
    p_tenant_id text,
    p_resource_key text,
    p_action_key text
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control
AS $function$
    SELECT EXISTS (
        SELECT 1
        FROM snarg_control.tenants AS t
        JOIN snarg_control.memberships AS m
          ON m.tenant_id = t.tenant_id
        JOIN snarg_control.principals AS p
          ON p.principal_id = m.principal_id
        JOIN snarg_control.membership_roles AS mr
          ON mr.tenant_id = m.tenant_id
         AND mr.membership_id = m.membership_id
        JOIN snarg_control.roles AS r
          ON r.role_id = mr.role_id
        JOIN snarg_control.role_permissions AS rp
          ON rp.role_id = r.role_id
        JOIN snarg_control.permissions AS perm
          ON perm.permission_id = rp.permission_id
        WHERE t.tenant_id = p_tenant_id
          AND t.status = 'active'
          AND p.issuer = p_issuer
          AND p.subject = p_subject
          AND p.principal_type = p_actor_type
          AND p_actor_type IN ('human', 'service', 'worker')
          AND p.status = 'active'
          AND m.status = 'active'
          AND m.not_before <= statement_timestamp()
          AND (m.expires_at IS NULL OR m.expires_at > statement_timestamp())
          AND r.status = 'active'
          AND perm.status = 'active'
          AND perm.resource_key = p_resource_key
          AND perm.action_key = p_action_key
    );
$function$;

ALTER FUNCTION snarg_control.authorize_operation(text, text, text, text, text, text)
    OWNER TO snarg_identity_verifier_owner;
REVOKE ALL ON FUNCTION snarg_control.authorize_operation(text, text, text, text, text, text) FROM PUBLIC;
-- Fail closed: do not expose caller-asserted identity parameters to the broker.
-- A later bridge must derive identity from the verified transaction binding and
-- must be covered by spoofing, replay, pooler, and privilege regression tests.
REVOKE ALL ON FUNCTION snarg_control.authorize_operation(text, text, text, text, text, text)
    FROM PUBLIC, snarg_broker_runtime;
GRANT EXECUTE ON FUNCTION snarg_control.authorize_operation(text, text, text, text, text, text)
    TO snarg_membership_provisioner_owner;

-- No table or authorization-function privileges are granted to the broker
-- runtime role. The prototype has no enabled broker authorization path yet.
REVOKE ALL ON ALL TABLES IN SCHEMA snarg_control FROM PUBLIC, snarg_broker_runtime;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA snarg_control FROM PUBLIC, snarg_broker_runtime;
REVOKE ALL ON FUNCTION snarg_control.reject_authority_audit_mutation() FROM PUBLIC;

COMMIT;
