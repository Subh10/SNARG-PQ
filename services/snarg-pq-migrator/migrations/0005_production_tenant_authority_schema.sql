-- Production-authored canonical tenant authority schema.
-- Schema and evidence foundations only: no runtime grants and no callable
-- authorization/provisioning APIs. Controlled mutation APIs must implement
-- the canonical pre-lock protocol before any runtime access is introduced.

SET LOCAL ROLE snarg_control_owner;

CREATE SCHEMA snarg_control AUTHORIZATION snarg_control_owner;
REVOKE ALL ON SCHEMA snarg_control FROM PUBLIC;

CREATE TABLE snarg_control.tenants (
    tenant_id text COLLATE "C" PRIMARY KEY
        CHECK (tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
    status text NOT NULL CHECK (status IN ('active', 'suspended', 'disabled')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE snarg_control.tenant_authority_state (
    tenant_id text COLLATE "C" PRIMARY KEY
        REFERENCES snarg_control.tenants(tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    authorization_epoch bigint NOT NULL DEFAULT 1
        CHECK (authorization_epoch > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE FUNCTION snarg_control.initialize_tenant_authority_state()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $fn$
BEGIN
    INSERT INTO snarg_control.tenant_authority_state (tenant_id)
    VALUES (NEW.tenant_id);
    RETURN NEW;
END
$fn$;
CREATE TRIGGER tenant_authority_state_initialize
    AFTER INSERT ON snarg_control.tenants
    FOR EACH ROW EXECUTE FUNCTION snarg_control.initialize_tenant_authority_state();

CREATE TABLE snarg_control.principals (
    principal_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    issuer text COLLATE "C" NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 512),
    subject text COLLATE "C" NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND 512),
    principal_type text NOT NULL CHECK (principal_type IN ('human', 'service', 'worker')),
    status text NOT NULL CHECK (status IN ('active', 'suspended', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (issuer, subject),
    UNIQUE (principal_id, issuer, subject, principal_type)
);

CREATE TABLE snarg_control.memberships (
    membership_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id text COLLATE "C" NOT NULL
        REFERENCES snarg_control.tenants(tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    principal_id bigint NOT NULL
        REFERENCES snarg_control.principals(principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    status text NOT NULL CHECK (status IN ('active', 'suspended', 'revoked')),
    not_before timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, membership_id),
    UNIQUE (tenant_id, membership_id, principal_id),
    CHECK (expires_at IS NULL OR expires_at > not_before)
);
CREATE UNIQUE INDEX memberships_one_live_episode_uq
    ON snarg_control.memberships (tenant_id, principal_id)
    WHERE status IN ('active', 'suspended');
CREATE INDEX memberships_principal_lookup_idx
    ON snarg_control.memberships (principal_id, tenant_id, membership_id);

CREATE TABLE snarg_control.catalogue_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    catalogue_version bigint NOT NULL DEFAULT 1 CHECK (catalogue_version > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
INSERT INTO snarg_control.catalogue_state(singleton) VALUES (true);

CREATE TABLE snarg_control.roles (
    role_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    role_key text COLLATE "C" NOT NULL UNIQUE
        CHECK (role_key ~ '^[a-z][a-z0-9_.:-]{0,95}$'),
    status text NOT NULL CHECK (status IN ('active', 'inactive')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE snarg_control.permissions (
    permission_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    resource_key text COLLATE "C" NOT NULL
        CHECK (resource_key ~ '^[a-z][a-z0-9_.:-]{0,127}$'),
    action_key text COLLATE "C" NOT NULL
        CHECK (action_key ~ '^[a-z][a-z0-9_.:-]{0,127}$'),
    status text NOT NULL CHECK (status IN ('active', 'inactive')),
    UNIQUE (resource_key, action_key)
);

CREATE TABLE snarg_control.role_permissions (
    role_id bigint NOT NULL REFERENCES snarg_control.roles(role_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    permission_id bigint NOT NULL REFERENCES snarg_control.permissions(permission_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE snarg_control.authorization_decisions (
    decision_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    decision_uuid uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    backend_pid integer NOT NULL CHECK (backend_pid > 0),
    transaction_id xid8 NOT NULL,
    consumed_challenge_id bigint NOT NULL CHECK (consumed_challenge_id > 0),
    assertion_decision_id bytea NOT NULL
        CHECK (octet_length(assertion_decision_id) BETWEEN 16 AND 64),
    trust_anchor_id bigint NOT NULL CHECK (trust_anchor_id > 0),
    trust_anchor_record_version bigint NOT NULL CHECK (trust_anchor_record_version > 0),
    tenant_id text COLLATE "C" NOT NULL
        REFERENCES snarg_control.tenants(tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    principal_id bigint
        REFERENCES snarg_control.principals(principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    membership_id bigint,
    actor_issuer text COLLATE "C" NOT NULL
        CHECK (octet_length(actor_issuer) BETWEEN 1 AND 512),
    actor_subject text COLLATE "C" NOT NULL
        CHECK (octet_length(actor_subject) BETWEEN 1 AND 512),
    actor_type text NOT NULL CHECK (actor_type IN ('human', 'service', 'worker')),
    resource_key text COLLATE "C" NOT NULL
        CHECK (resource_key ~ '^[a-z][a-z0-9_.:-]{0,127}$'),
    action_key text COLLATE "C" NOT NULL
        CHECK (action_key ~ '^[a-z][a-z0-9_.:-]{0,127}$'),
    allowed boolean NOT NULL,
    reason_code text NOT NULL CHECK (reason_code ~ '^[a-z][a-z0-9_.:-]{0,127}$'),
    authorization_epoch bigint NOT NULL CHECK (authorization_epoch > 0),
    catalogue_version bigint NOT NULL CHECK (catalogue_version > 0),
    correlation_id uuid NOT NULL,
    request_id text CHECK (request_id IS NULL OR octet_length(request_id) BETWEEN 1 AND 160),
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (tenant_id, membership_id, principal_id)
        REFERENCES snarg_control.memberships(tenant_id, membership_id, principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (membership_id IS NULL OR principal_id IS NOT NULL),
    UNIQUE (decision_id, tenant_id)
);
CREATE INDEX authorization_decisions_tenant_time_idx
    ON snarg_control.authorization_decisions
       (tenant_id, decided_at DESC, decision_id DESC);
CREATE INDEX authorization_decisions_transaction_idx
    ON snarg_control.authorization_decisions (backend_pid, transaction_id);

CREATE TABLE snarg_control.membership_roles (
    tenant_id text COLLATE "C" NOT NULL,
    membership_id bigint NOT NULL,
    role_id bigint NOT NULL REFERENCES snarg_control.roles(role_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    grantor_principal_id bigint,
    grantor_issuer text COLLATE "C",
    grantor_subject text COLLATE "C",
    grantor_type text CHECK (grantor_type IS NULL OR grantor_type IN ('human', 'service', 'worker')),
    grant_decision_id bigint,
    grant_correlation_id uuid,
    PRIMARY KEY (tenant_id, membership_id, role_id),
    FOREIGN KEY (tenant_id, membership_id)
        REFERENCES snarg_control.memberships(tenant_id, membership_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (grantor_principal_id, grantor_issuer, grantor_subject, grantor_type)
        REFERENCES snarg_control.principals(principal_id, issuer, subject, principal_type)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (grant_decision_id, tenant_id)
        REFERENCES snarg_control.authorization_decisions(decision_id, tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (
        (grantor_principal_id IS NULL AND grantor_issuer IS NULL
         AND grantor_subject IS NULL AND grantor_type IS NULL
         AND grant_decision_id IS NULL AND grant_correlation_id IS NULL)
        OR
        (grantor_principal_id IS NOT NULL AND grantor_issuer IS NOT NULL
         AND grantor_subject IS NOT NULL AND grantor_type IS NOT NULL
         AND grant_decision_id IS NOT NULL AND grant_correlation_id IS NOT NULL)
    ),
    CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);
CREATE INDEX membership_roles_active_idx
    ON snarg_control.membership_roles (tenant_id, membership_id, role_id)
    WHERE revoked_at IS NULL;

CREATE TABLE snarg_control.authority_audit (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_uuid uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    tenant_id text COLLATE "C"
        REFERENCES snarg_control.tenants(tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    backend_pid integer CHECK (backend_pid IS NULL OR backend_pid > 0),
    transaction_id xid8,
    consumed_challenge_id bigint CHECK (consumed_challenge_id IS NULL OR consumed_challenge_id > 0),
    assertion_decision_id bytea
        CHECK (assertion_decision_id IS NULL OR octet_length(assertion_decision_id) BETWEEN 16 AND 64),
    trust_anchor_id bigint CHECK (trust_anchor_id IS NULL OR trust_anchor_id > 0),
    trust_anchor_record_version bigint
        CHECK (trust_anchor_record_version IS NULL OR trust_anchor_record_version > 0),
    actor_issuer text COLLATE "C" NOT NULL CHECK (octet_length(actor_issuer) BETWEEN 1 AND 512),
    actor_subject text COLLATE "C" NOT NULL CHECK (octet_length(actor_subject) BETWEEN 1 AND 512),
    actor_type text NOT NULL CHECK (actor_type IN ('human', 'service', 'worker', 'system')),
    event_type text NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9_.:-]{0,127}$'),
    target_type text NOT NULL CHECK (target_type ~ '^[a-z][a-z0-9_.:-]{0,127}$'),
    target_id text NOT NULL CHECK (octet_length(target_id) BETWEEN 1 AND 256),
    decision text NOT NULL CHECK (decision IN ('allow', 'deny', 'change')),
    reason_code text NOT NULL CHECK (reason_code ~ '^[a-z][a-z0-9_.:-]{0,127}$'),
    correlation_id uuid NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object'),
    CHECK ((backend_pid IS NULL) = (transaction_id IS NULL)),
    CHECK ((consumed_challenge_id IS NULL) = (assertion_decision_id IS NULL)),
    CHECK ((trust_anchor_id IS NULL) = (trust_anchor_record_version IS NULL))
);
CREATE INDEX authority_audit_tenant_time_idx
    ON snarg_control.authority_audit (tenant_id, occurred_at DESC, event_id DESC);

CREATE TABLE snarg_control.authority_audit_outbox (
    event_id bigint PRIMARY KEY
        REFERENCES snarg_control.authority_audit(event_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    event_uuid uuid NOT NULL UNIQUE,
    tenant_id text COLLATE "C",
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

CREATE FUNCTION snarg_control.guard_tenant_lifecycle()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $fn$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'tenant records are retained' USING ERRCODE = '55000';
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
        RAISE EXCEPTION 'tenant identity is immutable' USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'disabled' AND NEW.status IS DISTINCT FROM OLD.status THEN
        RAISE EXCEPTION 'disabled tenant lifecycle is terminal' USING ERRCODE = '55000';
    END IF;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END
$fn$;
CREATE TRIGGER tenant_lifecycle_guard
    BEFORE UPDATE OR DELETE ON snarg_control.tenants
    FOR EACH ROW EXECUTE FUNCTION snarg_control.guard_tenant_lifecycle();

CREATE FUNCTION snarg_control.guard_principal_lifecycle()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $fn$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'principal records are retained' USING ERRCODE = '55000';
    END IF;
    IF NEW.issuer IS DISTINCT FROM OLD.issuer
       OR NEW.subject IS DISTINCT FROM OLD.subject
       OR NEW.principal_type IS DISTINCT FROM OLD.principal_type THEN
        RAISE EXCEPTION 'principal identity and actor class are immutable' USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'revoked' AND NEW.status IS DISTINCT FROM OLD.status THEN
        RAISE EXCEPTION 'revoked principal lifecycle is terminal' USING ERRCODE = '55000';
    END IF;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END
$fn$;
CREATE TRIGGER principal_lifecycle_guard
    BEFORE UPDATE OR DELETE ON snarg_control.principals
    FOR EACH ROW EXECUTE FUNCTION snarg_control.guard_principal_lifecycle();

CREATE FUNCTION snarg_control.guard_membership_lifecycle()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $fn$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'membership episodes are retained' USING ERRCODE = '55000';
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.principal_id IS DISTINCT FROM OLD.principal_id THEN
        RAISE EXCEPTION 'membership tenant and principal are immutable' USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'revoked' AND NEW.status IS DISTINCT FROM OLD.status THEN
        RAISE EXCEPTION 'revoked membership lifecycle is terminal' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$fn$;
CREATE TRIGGER membership_lifecycle_guard
    BEFORE UPDATE OR DELETE ON snarg_control.memberships
    FOR EACH ROW EXECUTE FUNCTION snarg_control.guard_membership_lifecycle();

CREATE FUNCTION snarg_control.reject_evidence_mutation()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $fn$
BEGIN
    RAISE EXCEPTION 'authority evidence is append-only' USING ERRCODE = '55000';
END
$fn$;
CREATE TRIGGER authority_audit_no_row_mutation
    BEFORE UPDATE OR DELETE ON snarg_control.authority_audit
    FOR EACH ROW EXECUTE FUNCTION snarg_control.reject_evidence_mutation();
CREATE TRIGGER authority_audit_no_truncate
    BEFORE TRUNCATE ON snarg_control.authority_audit
    FOR EACH STATEMENT EXECUTE FUNCTION snarg_control.reject_evidence_mutation();
CREATE TRIGGER authorization_decisions_no_row_mutation
    BEFORE UPDATE OR DELETE ON snarg_control.authorization_decisions
    FOR EACH ROW EXECUTE FUNCTION snarg_control.reject_evidence_mutation();
CREATE TRIGGER authorization_decisions_no_truncate
    BEFORE TRUNCATE ON snarg_control.authorization_decisions
    FOR EACH STATEMENT EXECUTE FUNCTION snarg_control.reject_evidence_mutation();

CREATE FUNCTION snarg_control.record_authorization_decision_audit()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, snarg_control
AS $fn$
BEGIN
    INSERT INTO snarg_control.authority_audit (
        tenant_id, backend_pid, transaction_id, consumed_challenge_id,
        assertion_decision_id, trust_anchor_id, trust_anchor_record_version,
        actor_issuer, actor_subject, actor_type, event_type, target_type,
        target_id, decision, reason_code, correlation_id, details
    )
    VALUES (
        NEW.tenant_id, NEW.backend_pid, NEW.transaction_id,
        NEW.consumed_challenge_id, NEW.assertion_decision_id,
        NEW.trust_anchor_id, NEW.trust_anchor_record_version,
        NEW.actor_issuer, NEW.actor_subject, NEW.actor_type,
        'authorization.decision', 'permission',
        NEW.resource_key || ':' || NEW.action_key,
        CASE WHEN NEW.allowed THEN 'allow' ELSE 'deny' END,
        NEW.reason_code, NEW.correlation_id,
        jsonb_build_object(
            'decision_uuid', NEW.decision_uuid,
            'principal_id', NEW.principal_id,
            'membership_id', NEW.membership_id,
            'authorization_epoch', NEW.authorization_epoch,
            'catalogue_version', NEW.catalogue_version,
            'request_id', NEW.request_id
        )
    );
    RETURN NEW;
END
$fn$;
CREATE TRIGGER authorization_decision_audit
    AFTER INSERT ON snarg_control.authorization_decisions
    FOR EACH ROW EXECUTE FUNCTION snarg_control.record_authorization_decision_audit();

CREATE FUNCTION snarg_control.enqueue_authority_audit_outbox()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $fn$
BEGIN
    INSERT INTO snarg_control.authority_audit_outbox
        (event_id, event_uuid, tenant_id, occurred_at, event_type, event_payload)
    VALUES
        (NEW.event_id, NEW.event_uuid, NEW.tenant_id, NEW.occurred_at, NEW.event_type,
         jsonb_build_object(
             'event_uuid', NEW.event_uuid,
             'tenant_id', NEW.tenant_id,
             'actor_issuer', NEW.actor_issuer,
             'actor_subject', NEW.actor_subject,
             'actor_type', NEW.actor_type,
             'event_type', NEW.event_type,
             'target_type', NEW.target_type,
             'target_id', NEW.target_id,
             'decision', NEW.decision,
             'reason_code', NEW.reason_code,
             'correlation_id', NEW.correlation_id,
             'occurred_at', NEW.occurred_at,
             'details', NEW.details
         ));
    RETURN NEW;
END
$fn$;
CREATE TRIGGER authority_audit_enqueue_outbox
    AFTER INSERT ON snarg_control.authority_audit
    FOR EACH ROW EXECUTE FUNCTION snarg_control.enqueue_authority_audit_outbox();

-- The control owner is the only owner of schema objects. No application role,
-- PUBLIC role, exporter, broker, API, worker or provisioner receives grants.
REVOKE ALL ON ALL TABLES IN SCHEMA snarg_control FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA snarg_control FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA snarg_control FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE snarg_control_owner
    REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE snarg_control_owner
    REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE snarg_control_owner
    REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

RESET ROLE;
