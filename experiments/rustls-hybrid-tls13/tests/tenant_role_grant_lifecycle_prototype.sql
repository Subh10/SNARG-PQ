-- Experimental, disposable-database model for immutable role grant episodes.
-- This is NOT a production migration. It installs the isolated effective-grant
-- authorization predicate after the tenant schema and transaction-bound bridge.
-- Apply after tenant_authority_schema_prototype.sql and transaction-bound bridge.

BEGIN;

-- Role classification is explicit; absence is interpreted as privileged.
CREATE TABLE snarg_control.role_classifications (
    role_id bigint PRIMARY KEY REFERENCES snarg_control.roles(role_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    classification text NOT NULL CHECK (classification IN ('privileged', 'standard')),
    policy_version bigint NOT NULL CHECK (policy_version > 0),
    classified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    classified_by_principal_id bigint NOT NULL
        REFERENCES snarg_control.principals(principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE VIEW snarg_control.effective_role_classifications AS
SELECT r.role_id,
       COALESCE(c.classification, 'privileged') AS classification,
       COALESCE(c.policy_version, 1) AS policy_version
  FROM snarg_control.roles AS r
  LEFT JOIN snarg_control.role_classifications AS c USING (role_id);

-- Delegation is exact to tenant, grantor membership, and role. No wildcard.
CREATE TABLE snarg_control.tenant_role_delegations (
    delegation_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id text NOT NULL,
    grantor_membership_id bigint NOT NULL,
    role_id bigint NOT NULL REFERENCES snarg_control.roles(role_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    valid_from timestamptz NOT NULL DEFAULT clock_timestamp(),
    valid_until timestamptz,
    delegated_by_principal_id bigint NOT NULL
        REFERENCES snarg_control.principals(principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    policy_version bigint NOT NULL CHECK (policy_version > 0),
    FOREIGN KEY (tenant_id, grantor_membership_id)
        REFERENCES snarg_control.memberships(tenant_id, membership_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (valid_until IS NULL OR valid_until > valid_from),
    UNIQUE (tenant_id, grantor_membership_id, role_id, delegation_id)
);

CREATE TABLE snarg_control.tenant_role_delegation_revocations (
    delegation_revocation_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    delegation_id bigint NOT NULL UNIQUE
        REFERENCES snarg_control.tenant_role_delegations(delegation_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_by_principal_id bigint NOT NULL
        REFERENCES snarg_control.principals(principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    reason_code text NOT NULL CHECK (length(reason_code) BETWEEN 1 AND 128)
);

CREATE FUNCTION snarg_control.reject_role_delegation_history_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $function$
BEGIN
    RAISE EXCEPTION 'role classification and delegation records are append-only'
        USING ERRCODE = '55000';
END
$function$;

CREATE TRIGGER role_delegations_append_only
    BEFORE UPDATE OR DELETE ON snarg_control.tenant_role_delegations
    FOR EACH ROW EXECUTE FUNCTION snarg_control.reject_role_delegation_history_mutation();
CREATE TRIGGER role_delegation_revocations_append_only
    BEFORE UPDATE OR DELETE ON snarg_control.tenant_role_delegation_revocations
    FOR EACH ROW EXECUTE FUNCTION snarg_control.reject_role_delegation_history_mutation();
CREATE TRIGGER role_classifications_append_only
    BEFORE UPDATE OR DELETE ON snarg_control.role_classifications
    FOR EACH ROW EXECUTE FUNCTION snarg_control.reject_role_delegation_history_mutation();

CREATE TABLE snarg_control.role_grant_requests (
    request_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id text NOT NULL,
    membership_id bigint NOT NULL,
    role_id bigint NOT NULL REFERENCES snarg_control.roles(role_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    requester_principal_id bigint NOT NULL REFERENCES snarg_control.principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    not_before timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz,
    reason_code text NOT NULL CHECK (length(reason_code) BETWEEN 1 AND 128),
    FOREIGN KEY (tenant_id, membership_id)
        REFERENCES snarg_control.memberships(tenant_id, membership_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (expires_at IS NULL OR expires_at > not_before),
    UNIQUE (request_id, request_digest)
);

CREATE TABLE snarg_control.role_grant_approvals (
    approval_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id bigint NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    approver_principal_id bigint NOT NULL REFERENCES snarg_control.principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    approval_expires_at timestamptz NOT NULL,
    FOREIGN KEY (request_id, request_digest)
        REFERENCES snarg_control.role_grant_requests(request_id, request_digest)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    UNIQUE (request_id, approver_principal_id),
    CHECK (approval_expires_at > approved_at)
);

CREATE FUNCTION snarg_control.check_role_grant_approval()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $function$
DECLARE
    v_requester bigint;
BEGIN
    SELECT requester_principal_id INTO v_requester
      FROM snarg_control.role_grant_requests
     WHERE request_id = NEW.request_id;
    IF NOT FOUND OR NEW.approver_principal_id = v_requester THEN
        RAISE EXCEPTION 'requester cannot approve own role grant request'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$function$;

CREATE TRIGGER role_grant_approval_separation_of_duties
    BEFORE INSERT ON snarg_control.role_grant_approvals
    FOR EACH ROW EXECUTE FUNCTION snarg_control.check_role_grant_approval();

CREATE TABLE snarg_control.role_grant_episodes (
    grant_episode_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id bigint NOT NULL UNIQUE REFERENCES snarg_control.role_grant_requests(request_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    tenant_id text NOT NULL,
    membership_id bigint NOT NULL,
    role_id bigint NOT NULL REFERENCES snarg_control.roles(role_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    not_before timestamptz NOT NULL,
    expires_at timestamptz,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    FOREIGN KEY (tenant_id, membership_id)
        REFERENCES snarg_control.memberships(tenant_id, membership_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (expires_at IS NULL OR expires_at > not_before)
);

CREATE FUNCTION snarg_control.require_two_role_grant_approvals()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $function$
DECLARE
    v_request snarg_control.role_grant_requests%ROWTYPE;
    v_approval_count integer;
BEGIN
    SELECT * INTO v_request
      FROM snarg_control.role_grant_requests
     WHERE request_id = NEW.request_id;
    IF NOT FOUND
       OR NEW.tenant_id <> v_request.tenant_id
       OR NEW.membership_id <> v_request.membership_id
       OR NEW.role_id <> v_request.role_id
       OR NEW.not_before <> v_request.not_before
       OR NEW.expires_at IS DISTINCT FROM v_request.expires_at
       OR NEW.request_digest <> v_request.request_digest THEN
        RAISE EXCEPTION 'grant episode does not match immutable request'
            USING ERRCODE = '23514';
    END IF;

    SELECT count(*) INTO v_approval_count
      FROM snarg_control.role_grant_approvals
     WHERE request_id = NEW.request_id
       AND request_digest = NEW.request_digest
       AND approved_at <= clock_timestamp()
       AND approval_expires_at > clock_timestamp();
    IF v_approval_count < 2 THEN
        RAISE EXCEPTION 'two distinct current approvals are required'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$function$;

CREATE TRIGGER role_grant_episode_requires_two_approvals
    BEFORE INSERT ON snarg_control.role_grant_episodes
    FOR EACH ROW EXECUTE FUNCTION snarg_control.require_two_role_grant_approvals();

CREATE TABLE snarg_control.role_grant_revocations (
    revocation_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    grant_episode_id bigint NOT NULL UNIQUE
        REFERENCES snarg_control.role_grant_episodes(grant_episode_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoker_principal_id bigint NOT NULL REFERENCES snarg_control.principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    reason_code text NOT NULL CHECK (length(reason_code) BETWEEN 1 AND 128),
    correlation_id text NOT NULL CHECK (length(correlation_id) BETWEEN 1 AND 128)
);

CREATE FUNCTION snarg_control.reject_role_grant_history_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $function$
BEGIN
    RAISE EXCEPTION 'role grant lifecycle records are append-only'
        USING ERRCODE = '55000';
END
$function$;

CREATE TRIGGER role_grant_requests_append_only
    BEFORE UPDATE OR DELETE ON snarg_control.role_grant_requests
    FOR EACH ROW EXECUTE FUNCTION snarg_control.reject_role_grant_history_mutation();
CREATE TRIGGER role_grant_approvals_append_only
    BEFORE UPDATE OR DELETE ON snarg_control.role_grant_approvals
    FOR EACH ROW EXECUTE FUNCTION snarg_control.reject_role_grant_history_mutation();
CREATE TRIGGER role_grant_episodes_append_only
    BEFORE UPDATE OR DELETE ON snarg_control.role_grant_episodes
    FOR EACH ROW EXECUTE FUNCTION snarg_control.reject_role_grant_history_mutation();
CREATE TRIGGER role_grant_revocations_append_only
    BEFORE UPDATE OR DELETE ON snarg_control.role_grant_revocations
    FOR EACH ROW EXECUTE FUNCTION snarg_control.reject_role_grant_history_mutation();


-- Approval provenance boundary: the caller supplies no approver identity.
-- The identity is resolved only from the verifier-owned transaction binding.
GRANT USAGE ON SCHEMA snarg_identity TO snarg_identity_verifier_owner;
GRANT SELECT ON snarg_identity.bindings TO snarg_identity_verifier_owner;
GRANT SELECT ON snarg_control.role_grant_requests, snarg_control.principals,
    snarg_control.memberships TO snarg_identity_verifier_owner;
GRANT SELECT ON snarg_control.tenant_role_delegations,
    snarg_control.tenant_role_delegation_revocations
    TO snarg_identity_verifier_owner;
GRANT INSERT ON snarg_control.role_grant_approvals TO snarg_identity_verifier_owner;

CREATE FUNCTION snarg_control.record_role_grant_approval(
    p_request_id bigint,
    p_request_digest bytea,
    p_approval_expires_at timestamptz
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control, snarg_identity
AS $approval$
DECLARE
    v_binding snarg_identity.bindings%ROWTYPE;
    v_approver_id bigint;
    v_approver_membership_id bigint;
    v_request snarg_control.role_grant_requests%ROWTYPE;
    v_approval_id bigint;
BEGIN
    SELECT * INTO v_binding
      FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;

    IF NOT FOUND OR v_binding.actor_type <> 'human' THEN
        RAISE EXCEPTION 'verified human transaction identity required'
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_request
      FROM snarg_control.role_grant_requests
     WHERE request_id = p_request_id
       AND request_digest = p_request_digest;

    IF NOT FOUND OR v_request.tenant_id <> v_binding.tenant_id THEN
        RAISE EXCEPTION 'role grant request is not in verified tenant scope'
            USING ERRCODE = '42501';
    END IF;

    SELECT p.principal_id, m.membership_id
      INTO v_approver_id, v_approver_membership_id
      FROM snarg_control.principals AS p
      JOIN snarg_control.memberships AS m
        ON m.principal_id = p.principal_id
       AND m.tenant_id = v_binding.tenant_id
       AND m.status = 'active'
       AND m.not_before <= clock_timestamp()
       AND (m.expires_at IS NULL OR m.expires_at > clock_timestamp())
     WHERE p.issuer = v_binding.issuer
       AND p.subject = v_binding.subject_id
       AND p.principal_type = 'human'
       AND p.status = 'active';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'verified approver must be an active human tenant member'
            USING ERRCODE = '42501';
    END IF;

    IF v_approver_id = v_request.requester_principal_id THEN
        RAISE EXCEPTION 'requester cannot approve own role grant request'
            USING ERRCODE = '42501';
    END IF;

    IF NOT EXISTS (
        SELECT 1
          FROM snarg_control.tenant_role_delegations AS d
          LEFT JOIN snarg_control.tenant_role_delegation_revocations AS x
            ON x.delegation_id = d.delegation_id
         WHERE d.tenant_id = v_binding.tenant_id
           AND d.grantor_membership_id = v_approver_membership_id
           AND d.role_id = v_request.role_id
           AND d.valid_from <= clock_timestamp()
           AND (d.valid_until IS NULL OR d.valid_until > clock_timestamp())
           AND x.delegation_id IS NULL
    ) THEN
        RAISE EXCEPTION 'verified approver lacks exact tenant and role delegation'
            USING ERRCODE = '42501';
    END IF;

    -- Tenant membership is necessary but not sufficient: approval is a
    -- delegated administrative capability, evaluated against the live role
    -- and permission catalogue for the verified transaction identity.
    -- Use the transaction-bound authorization path so tenant and
    -- catalogue epochs remain locked through the approval insert. This
    -- serializes approval against membership/principal/permission revocation.
    IF NOT snarg_control.authorize_current_operation(
        'tenant.role_grants',
        'approve'
    ) THEN
        RAISE EXCEPTION 'verified approver lacks tenant role-grant approval authority'
            USING ERRCODE = '42501';
    END IF;

    IF p_approval_expires_at IS NULL
       OR p_approval_expires_at <= clock_timestamp()
       OR p_approval_expires_at > clock_timestamp() + interval '1 hour' THEN
        RAISE EXCEPTION 'approval expiry must be within the next hour'
            USING ERRCODE = '22023';
    END IF;

    INSERT INTO snarg_control.role_grant_approvals
        (request_id, request_digest, approver_principal_id, approval_expires_at)
    VALUES
        (p_request_id, p_request_digest, v_approver_id, p_approval_expires_at)
    RETURNING approval_id INTO v_approval_id;

    RETURN v_approval_id;
END
$approval$;

ALTER FUNCTION snarg_control.record_role_grant_approval(bigint, bytea, timestamptz)
    OWNER TO snarg_identity_verifier_owner;
REVOKE ALL ON FUNCTION snarg_control.record_role_grant_approval(bigint, bytea, timestamptz)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_control.record_role_grant_approval(bigint, bytea, timestamptz)
    TO snarg_broker_runtime;
REVOKE INSERT, UPDATE, DELETE ON snarg_control.role_grant_approvals
    FROM PUBLIC, snarg_broker_runtime, snarg_provisioning_runtime,
         snarg_runtime_a, snarg_runtime_b;
-- Reassert the narrow SECURITY DEFINER owner's insert capability after all
-- runtime revocations; callers still cannot write the table directly.
GRANT INSERT ON snarg_control.role_grant_approvals
    TO snarg_identity_verifier_owner;
-- INSERT ... RETURNING approval_id also requires SELECT on that returned
-- column. Keep the read grant column-scoped rather than exposing approval data.
GRANT SELECT (approval_id) ON snarg_control.role_grant_approvals
    TO snarg_identity_verifier_owner;
GRANT USAGE, SELECT ON SEQUENCE snarg_control.role_grant_approvals_approval_id_seq
    TO snarg_identity_verifier_owner;


-- Runtime roles must never mutate role-grant lifecycle tables directly.
-- Mutation APIs will be introduced only after verified-actor, atomic grant
-- and revocation functions are implemented and covered by adversarial tests.
-- Keep the verifier owner limited to approval insertion; it cannot create
-- grant episodes or revocations. PUBLIC and all application runtimes receive
-- no direct table or sequence access.
REVOKE ALL ON ALL TABLES IN SCHEMA snarg_control
    FROM PUBLIC, snarg_broker_runtime, snarg_provisioning_runtime,
         snarg_runtime_a, snarg_runtime_b;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA snarg_control
    FROM PUBLIC, snarg_broker_runtime, snarg_provisioning_runtime,
         snarg_runtime_a, snarg_runtime_b;


-- Effective authorization is sourced exclusively from immutable grant
-- episodes. Legacy membership_roles is deliberately not consulted here.
GRANT SELECT ON snarg_control.role_grant_episodes,
    snarg_control.role_grant_revocations TO snarg_identity_verifier_owner;
GRANT SELECT ON snarg_control.role_grant_episodes TO snarg_control_owner;

CREATE OR REPLACE FUNCTION snarg_control.authorize_operation(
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
AS $effective_authorization$
    SELECT EXISTS (
        SELECT 1
          FROM snarg_control.tenants AS t
          JOIN snarg_control.memberships AS m
            ON m.tenant_id = t.tenant_id
          JOIN snarg_control.principals AS p
            ON p.principal_id = m.principal_id
          JOIN snarg_control.role_grant_episodes AS ge
            ON ge.tenant_id = m.tenant_id
           AND ge.membership_id = m.membership_id
          JOIN snarg_control.roles AS r
            ON r.role_id = ge.role_id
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
           AND ge.not_before <= statement_timestamp()
           AND (ge.expires_at IS NULL OR ge.expires_at > statement_timestamp())
           AND NOT EXISTS (
               SELECT 1
                 FROM snarg_control.role_grant_revocations AS gr
                WHERE gr.grant_episode_id = ge.grant_episode_id
           )
           AND r.status = 'active'
           AND perm.status = 'active'
           AND perm.resource_key = p_resource_key
           AND perm.action_key = p_action_key
    );
$effective_authorization$;

ALTER FUNCTION snarg_control.authorize_operation(text, text, text, text, text, text)
    OWNER TO snarg_identity_verifier_owner;
-- Caller-asserted identity authorization is an internal-only primitive.
-- No application/runtime principal may execute it; the dedicated NOLOGIN
-- SECURITY DEFINER owners may use it only inside reviewed control-plane APIs.
REVOKE ALL ON FUNCTION snarg_control.authorize_operation(text, text, text, text, text, text)
    FROM PUBLIC, snarg_broker_runtime, snarg_provisioning_runtime,
         snarg_runtime_a, snarg_runtime_b;
GRANT EXECUTE ON FUNCTION snarg_control.authorize_operation(text, text, text, text, text, text)
    TO snarg_membership_provisioner_owner;

-- A grant or revocation changes the tenant's effective authority. The trigger
-- is owned by the control-plane owner and updates the epoch in the same
-- transaction as the append-only history row.
CREATE FUNCTION snarg_control.bump_grant_authority_epoch()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control
AS $grant_epoch$
DECLARE
    v_tenant_id text;
BEGIN
    IF TG_TABLE_NAME IN ('role_grant_episodes', 'tenant_role_delegations') THEN
        v_tenant_id := NEW.tenant_id;
    ELSIF TG_TABLE_NAME = 'role_grant_revocations' THEN
        SELECT ge.tenant_id INTO v_tenant_id
          FROM snarg_control.role_grant_episodes AS ge
         WHERE ge.grant_episode_id = NEW.grant_episode_id;
    ELSE
        SELECT d.tenant_id INTO v_tenant_id
          FROM snarg_control.tenant_role_delegations AS d
         WHERE d.delegation_id = NEW.delegation_id;
    END IF;

    UPDATE snarg_control.tenant_authority_state
       SET authorization_epoch = authorization_epoch + 1,
           updated_at = clock_timestamp()
     WHERE tenant_id = v_tenant_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant authorization epoch row is missing'
            USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END
$grant_epoch$;

ALTER FUNCTION snarg_control.bump_grant_authority_epoch()
    OWNER TO snarg_control_owner;
REVOKE ALL ON FUNCTION snarg_control.bump_grant_authority_epoch() FROM PUBLIC;

CREATE TRIGGER role_grant_episode_bumps_tenant_epoch
    AFTER INSERT ON snarg_control.role_grant_episodes
    FOR EACH ROW EXECUTE FUNCTION snarg_control.bump_grant_authority_epoch();
CREATE TRIGGER role_grant_revocation_bumps_tenant_epoch
    AFTER INSERT ON snarg_control.role_grant_revocations
    FOR EACH ROW EXECUTE FUNCTION snarg_control.bump_grant_authority_epoch();
CREATE TRIGGER role_delegation_bumps_tenant_epoch
    AFTER INSERT ON snarg_control.tenant_role_delegations
    FOR EACH ROW EXECUTE FUNCTION snarg_control.bump_grant_authority_epoch();
CREATE TRIGGER role_delegation_revocation_bumps_tenant_epoch
    AFTER INSERT ON snarg_control.tenant_role_delegation_revocations
    FOR EACH ROW EXECUTE FUNCTION snarg_control.bump_grant_authority_epoch();


-- Atomic grant activation and revocation use a dedicated NOLOGIN owner;
-- the assertion verifier remains unable to mint or revoke grants directly.
DO $role$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                    WHERE rolname = 'snarg_role_grant_mutator_owner') THEN
        CREATE ROLE snarg_role_grant_mutator_owner
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    END IF;
END
$role$;
GRANT USAGE ON SCHEMA snarg_control, snarg_identity
    TO snarg_role_grant_mutator_owner;
GRANT SELECT ON snarg_identity.bindings,
    snarg_control.role_grant_requests, snarg_control.role_grant_approvals,
    snarg_control.role_grant_episodes, snarg_control.role_grant_revocations,
    snarg_control.principals, snarg_control.memberships,
    snarg_control.tenant_role_delegations,
    snarg_control.tenant_role_delegation_revocations
    TO snarg_role_grant_mutator_owner;
GRANT INSERT ON snarg_control.role_grant_episodes,
    snarg_control.role_grant_revocations,
    snarg_control.authority_audit TO snarg_role_grant_mutator_owner;
GRANT USAGE, SELECT ON SEQUENCE
    snarg_control.role_grant_episodes_grant_episode_id_seq,
    snarg_control.role_grant_revocations_revocation_id_seq,
    snarg_control.authority_audit_event_id_seq
    TO snarg_role_grant_mutator_owner;
GRANT EXECUTE ON FUNCTION snarg_control.authorize_current_operation(text, text)
    TO snarg_role_grant_mutator_owner;
GRANT EXECUTE ON FUNCTION snarg_control.authorize_operation(text, text, text, text, text, text)
    TO snarg_role_grant_mutator_owner;
GRANT SELECT ON snarg_control.tenant_authority_state TO snarg_role_grant_mutator_owner;
GRANT UPDATE (authorization_epoch) ON snarg_control.tenant_authority_state
    TO snarg_role_grant_mutator_owner;
GRANT SELECT ON snarg_control.roles, snarg_control.effective_role_classifications,
    snarg_control.role_classifications TO snarg_role_grant_mutator_owner;
GRANT SELECT ON snarg_control.tenant_role_delegations,
    snarg_control.tenant_role_delegation_revocations TO snarg_control_owner;
GRANT UPDATE (delegation_id) ON snarg_control.tenant_role_delegations
    TO snarg_role_grant_mutator_owner;
GRANT UPDATE (membership_id) ON snarg_control.memberships
    TO snarg_role_grant_mutator_owner;
GRANT INSERT ON snarg_control.tenant_role_delegations,
    snarg_control.tenant_role_delegation_revocations TO snarg_role_grant_mutator_owner;
GRANT USAGE, SELECT ON SEQUENCE
    snarg_control.tenant_role_delegations_delegation_id_seq,
    snarg_control.tenant_role_delegation_revocations_delegation_revocation_id_seq
    TO snarg_role_grant_mutator_owner;

CREATE FUNCTION snarg_control.activate_role_grant(
    p_request_id bigint,
    p_request_digest bytea,
    p_correlation_id text
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control, snarg_identity
AS $activate_grant$
DECLARE
    v_binding snarg_identity.bindings%ROWTYPE;
    v_actor_id bigint;
    v_request snarg_control.role_grant_requests%ROWTYPE;
    v_approval record;
    v_delegation_id bigint;
    v_approval_count integer := 0;
    v_episode_id bigint;
BEGIN
    IF p_request_id IS NULL
       OR p_request_digest IS NULL
       OR octet_length(p_request_digest) <> 32
       OR p_correlation_id IS NULL
       OR length(p_correlation_id) NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION 'invalid grant activation arguments'
            USING ERRCODE = '22023';
    END IF;

    SELECT * INTO v_binding
      FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;
    IF NOT FOUND OR v_binding.actor_type <> 'human' THEN
        RAISE EXCEPTION 'verified human transaction identity required'
            USING ERRCODE = '42501';
    END IF;

    SELECT p.principal_id INTO v_actor_id
      FROM snarg_control.principals AS p
     WHERE p.issuer = v_binding.issuer
       AND p.subject = v_binding.subject_id
       AND p.principal_type = 'human'
       AND p.status = 'active'
     FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'verified grant activator is not an active human principal'
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_request
      FROM snarg_control.role_grant_requests
     WHERE request_id = p_request_id
       AND request_digest = p_request_digest
     FOR UPDATE;
    IF NOT FOUND OR v_request.tenant_id <> v_binding.tenant_id THEN
        RAISE EXCEPTION 'grant request is not in verified tenant scope'
            USING ERRCODE = '42501';
    END IF;

    IF v_request.not_before > clock_timestamp()
       OR (v_request.expires_at IS NOT NULL
           AND v_request.expires_at <= clock_timestamp()) THEN
        RAISE EXCEPTION 'grant request is not currently eligible for activation'
            USING ERRCODE = '42501';
    END IF;

    IF NOT snarg_control.authorize_current_operation(
        'tenant.role_grants', 'activate'
    ) THEN
        RAISE EXCEPTION 'verified actor lacks role-grant activation authority'
            USING ERRCODE = '42501';
    END IF;

    -- Serialize the live approver-capability checks with grant/revocation
    -- epoch changes. Grant lifecycle triggers update this row in the same
    -- transaction, so an approval capability cannot be revoked between the
    -- revalidation below and grant activation.
    PERFORM 1
      FROM snarg_control.tenant_authority_state
     WHERE tenant_id = v_request.tenant_id
     FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant authority state is missing'
            USING ERRCODE = '23503';
    END IF;

    -- Stable lock order: request, tenant authority epoch, approval/principal/
    -- membership rows ordered by approver, then exact delegation rows.
    -- Delegation revocation APIs must lock the delegation row FOR UPDATE.
    FOR v_approval IN
        SELECT a.approval_id, a.approver_principal_id,
               a.approved_at, a.approval_expires_at,
               p.issuer, p.subject, m.membership_id
          FROM snarg_control.role_grant_approvals AS a
          JOIN snarg_control.principals AS p
            ON p.principal_id = a.approver_principal_id
          JOIN snarg_control.memberships AS m
            ON m.principal_id = p.principal_id
           AND m.tenant_id = v_request.tenant_id
         WHERE a.request_id = v_request.request_id
           AND a.request_digest = v_request.request_digest
           AND a.approved_at <= clock_timestamp()
           AND a.approval_expires_at > clock_timestamp()
           AND a.approver_principal_id <> v_request.requester_principal_id
           AND p.principal_type = 'human'
           AND p.status = 'active'
           AND m.status = 'active'
           AND m.not_before <= clock_timestamp()
           AND (m.expires_at IS NULL OR m.expires_at > clock_timestamp())
         ORDER BY a.approver_principal_id
         FOR SHARE OF a, p, m
    LOOP
        -- Approval is not a permanent authorization snapshot: the approver
        -- must still hold the live effective approval capability at activation.
        IF NOT snarg_control.authorize_operation(
            v_approval.issuer,
            v_approval.subject,
            'human',
            v_request.tenant_id,
            'tenant.role_grants',
            'approve'
        ) THEN
            RAISE EXCEPTION 'recorded approver no longer has live approval authority'
                USING ERRCODE = '42501';
        END IF;

        SELECT d.delegation_id INTO v_delegation_id
          FROM snarg_control.tenant_role_delegations AS d
          LEFT JOIN snarg_control.tenant_role_delegation_revocations AS x
            ON x.delegation_id = d.delegation_id
         WHERE d.tenant_id = v_request.tenant_id
           AND d.grantor_membership_id = v_approval.membership_id
           AND d.role_id = v_request.role_id
           AND d.valid_from <= clock_timestamp()
           AND (d.valid_until IS NULL OR d.valid_until > clock_timestamp())
           AND x.delegation_id IS NULL
         ORDER BY d.delegation_id
         LIMIT 1
         FOR SHARE OF d;
        IF FOUND THEN
            v_approval_count := v_approval_count + 1;
        END IF;
    END LOOP;

    IF v_approval_count < 2 THEN
        RAISE EXCEPTION 'two distinct live, delegated approvals are required'
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO snarg_control.role_grant_episodes
        (request_id, tenant_id, membership_id, role_id,
         not_before, expires_at, request_digest)
    VALUES
        (v_request.request_id, v_request.tenant_id, v_request.membership_id,
         v_request.role_id, v_request.not_before, v_request.expires_at,
         v_request.request_digest)
    RETURNING grant_episode_id INTO v_episode_id;

    INSERT INTO snarg_control.authority_audit
        (tenant_id, actor_issuer, actor_subject, event_type, target_type,
         target_id, decision, reason_code, correlation_id, details)
    VALUES
        (v_request.tenant_id, v_binding.issuer, v_binding.subject_id,
         'role_grant.activated', 'role_grant_episode',
         v_episode_id::text, 'change', v_request.reason_code,
         p_correlation_id,
         jsonb_build_object(
             'request_id', v_request.request_id,
             'role_id', v_request.role_id,
             'membership_id', v_request.membership_id,
             'approval_count', v_approval_count
         ));

    -- The AFTER INSERT trigger advances the tenant authorization epoch in
    -- this same transaction. Any audit or epoch failure aborts all writes.
    RETURN v_episode_id;
END
$activate_grant$;

ALTER FUNCTION snarg_control.activate_role_grant(bigint, bytea, text)
    OWNER TO snarg_role_grant_mutator_owner;
-- Reassert the mutator's row-read boundary after ownership is assigned.
GRANT SELECT ON snarg_control.principals, snarg_control.memberships
    TO snarg_role_grant_mutator_owner;
-- PostgreSQL requires UPDATE privilege on at least one column of each
-- relation used by SELECT ... FOR SHARE/UPDATE. Keep this column-scoped to
-- immutable identity keys; the owner is exposed only through fixed APIs.
GRANT UPDATE (request_id) ON snarg_control.role_grant_requests
    TO snarg_role_grant_mutator_owner;
GRANT UPDATE (approval_id) ON snarg_control.role_grant_approvals
    TO snarg_role_grant_mutator_owner;
GRANT UPDATE (principal_id) ON snarg_control.principals
    TO snarg_role_grant_mutator_owner;
GRANT UPDATE (membership_id) ON snarg_control.memberships
    TO snarg_role_grant_mutator_owner;
GRANT UPDATE (delegation_id) ON snarg_control.tenant_role_delegations
    TO snarg_role_grant_mutator_owner;
GRANT UPDATE (grant_episode_id) ON snarg_control.role_grant_episodes
    TO snarg_role_grant_mutator_owner;
REVOKE ALL ON FUNCTION snarg_control.activate_role_grant(bigint, bytea, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_control.activate_role_grant(bigint, bytea, text)
    TO snarg_broker_runtime;

CREATE FUNCTION snarg_control.revoke_role_grant(
    p_grant_episode_id bigint,
    p_reason_code text,
    p_correlation_id text
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control, snarg_identity
AS $revoke_grant$
DECLARE
    v_binding snarg_identity.bindings%ROWTYPE;
    v_actor_id bigint;
    v_episode snarg_control.role_grant_episodes%ROWTYPE;
    v_revocation_id bigint;
BEGIN
    IF p_grant_episode_id IS NULL
       OR p_reason_code IS NULL
       OR length(p_reason_code) NOT BETWEEN 1 AND 128
       OR p_correlation_id IS NULL
       OR length(p_correlation_id) NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION 'invalid grant revocation arguments'
            USING ERRCODE = '22023';
    END IF;

    SELECT * INTO v_binding
      FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;
    IF NOT FOUND OR v_binding.actor_type <> 'human' THEN
        RAISE EXCEPTION 'verified human transaction identity required'
            USING ERRCODE = '42501';
    END IF;

    SELECT p.principal_id INTO v_actor_id
      FROM snarg_control.principals AS p
     WHERE p.issuer = v_binding.issuer
       AND p.subject = v_binding.subject_id
       AND p.principal_type = 'human'
       AND p.status = 'active'
     FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'verified grant revoker is not an active human principal'
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_episode
      FROM snarg_control.role_grant_episodes
     WHERE grant_episode_id = p_grant_episode_id
     FOR UPDATE;
    IF NOT FOUND OR v_episode.tenant_id <> v_binding.tenant_id THEN
        RAISE EXCEPTION 'grant episode is not in verified tenant scope'
            USING ERRCODE = '42501';
    END IF;

    IF NOT snarg_control.authorize_current_operation(
        'tenant.role_grants', 'revoke'
    ) THEN
        RAISE EXCEPTION 'verified actor lacks role-grant revocation authority'
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO snarg_control.role_grant_revocations
        (grant_episode_id, revoker_principal_id, reason_code, correlation_id)
    VALUES
        (v_episode.grant_episode_id, v_actor_id, p_reason_code, p_correlation_id)
    RETURNING revocation_id INTO v_revocation_id;

    INSERT INTO snarg_control.authority_audit
        (tenant_id, actor_issuer, actor_subject, event_type, target_type,
         target_id, decision, reason_code, correlation_id, details)
    VALUES
        (v_episode.tenant_id, v_binding.issuer, v_binding.subject_id,
         'role_grant.revoked', 'role_grant_episode',
         v_episode.grant_episode_id::text, 'change', p_reason_code,
         p_correlation_id,
         jsonb_build_object(
             'grant_episode_id', v_episode.grant_episode_id,
             'request_id', v_episode.request_id,
             'role_id', v_episode.role_id,
             'membership_id', v_episode.membership_id
         ));

    -- The AFTER INSERT trigger advances the tenant authorization epoch in
    -- this same transaction. Any audit or epoch failure aborts all writes.
    RETURN v_revocation_id;
END
$revoke_grant$;

ALTER FUNCTION snarg_control.revoke_role_grant(bigint, text, text)
    OWNER TO snarg_role_grant_mutator_owner;
REVOKE ALL ON FUNCTION snarg_control.revoke_role_grant(bigint, text, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_control.revoke_role_grant(bigint, text, text)
    TO snarg_broker_runtime;


-- F-02: verified-identity delegation lifecycle APIs.
-- Tenant epoch is locked before delegation rows, matching activation's
-- epoch-then-delegation lock order.
CREATE FUNCTION snarg_control.create_role_delegation(
    p_grantor_membership_id bigint,
    p_role_id bigint,
    p_valid_from timestamptz,
    p_valid_until timestamptz,
    p_reason_code text,
    p_correlation_id text
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control, snarg_identity
AS $create_delegation$
DECLARE
    v_binding snarg_identity.bindings%ROWTYPE;
    v_actor_id bigint;
    v_actor_membership_id bigint;
    v_policy_version bigint;
    v_delegation_id bigint;
    v_now timestamptz := clock_timestamp();
    v_effective_from timestamptz := COALESCE(p_valid_from, clock_timestamp());
BEGIN
    IF p_grantor_membership_id IS NULL OR p_role_id IS NULL
       OR p_reason_code IS NULL OR length(p_reason_code) NOT BETWEEN 1 AND 128
       OR p_correlation_id IS NULL OR length(p_correlation_id) NOT BETWEEN 1 AND 128
       OR p_valid_until IS NULL
       OR p_valid_until <= v_effective_from
       OR p_valid_until > v_effective_from + interval '1 year'
       OR v_effective_from < v_now - interval '1 second'
       OR v_effective_from > v_now + interval '30 days' THEN
        RAISE EXCEPTION 'invalid role delegation arguments' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO v_binding
      FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;
    IF NOT FOUND OR v_binding.actor_type <> 'human' THEN
        RAISE EXCEPTION 'verified human transaction identity required'
            USING ERRCODE = '42501';
    END IF;

    SELECT p.principal_id INTO v_actor_id
      FROM snarg_control.principals AS p
     WHERE p.issuer = v_binding.issuer AND p.subject = v_binding.subject_id
       AND p.principal_type = 'human' AND p.status = 'active';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'verified delegator is not an active human principal'
            USING ERRCODE = '42501';
    END IF;

    PERFORM 1 FROM snarg_control.tenant_authority_state
     WHERE tenant_id = v_binding.tenant_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant authority state is missing' USING ERRCODE = '23503';
    END IF;

    SELECT m.membership_id INTO v_actor_membership_id
      FROM snarg_control.memberships AS m
     WHERE m.tenant_id = v_binding.tenant_id
       AND m.principal_id = v_actor_id AND m.status = 'active'
       AND m.not_before <= clock_timestamp()
       AND (m.expires_at IS NULL OR m.expires_at > clock_timestamp());
    IF NOT FOUND THEN
        RAISE EXCEPTION 'delegator must be an active tenant member'
            USING ERRCODE = '42501';
    END IF;

    IF NOT snarg_control.authorize_current_operation(
        'tenant.role_grants', 'delegate'
    ) THEN
        RAISE EXCEPTION 'verified actor lacks delegation authority'
            USING ERRCODE = '42501';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM snarg_control.memberships AS m
         WHERE m.tenant_id = v_binding.tenant_id
           AND m.membership_id = p_grantor_membership_id
           AND m.status = 'active'
           AND m.not_before <= clock_timestamp()
           AND (m.expires_at IS NULL OR m.expires_at > clock_timestamp())
    ) THEN
        RAISE EXCEPTION 'delegation target must be an active member of verified tenant'
            USING ERRCODE = '42501';
    END IF;

    SELECT c.policy_version INTO v_policy_version
      FROM snarg_control.effective_role_classifications AS c
      JOIN snarg_control.roles AS r ON r.role_id = c.role_id
     WHERE c.role_id = p_role_id
       AND c.classification = 'standard'
       AND r.status = 'active';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'only explicitly classified standard roles may be delegated'
            USING ERRCODE = '42501';
    END IF;

    -- Delegation is a narrowing operation: the delegator must already hold
    -- the exact effective role being delegated, in addition to the explicit
    -- delegate capability. This prevents privilege amplification.
    IF NOT EXISTS (
        SELECT 1 FROM snarg_control.role_grant_episodes AS ge
         WHERE ge.tenant_id = v_binding.tenant_id
           AND ge.membership_id = v_actor_membership_id
           AND ge.role_id = p_role_id
           AND ge.not_before <= clock_timestamp()
           AND (ge.expires_at IS NULL OR ge.expires_at > clock_timestamp())
           AND NOT EXISTS (
               SELECT 1 FROM snarg_control.role_grant_revocations AS gr
                WHERE gr.grant_episode_id = ge.grant_episode_id
           )
    ) THEN
        RAISE EXCEPTION 'delegator must already hold the exact effective role'
            USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1 FROM snarg_control.tenant_role_delegations AS d
        LEFT JOIN snarg_control.tenant_role_delegation_revocations AS x
          ON x.delegation_id = d.delegation_id
        WHERE d.tenant_id = v_binding.tenant_id
          AND d.grantor_membership_id = p_grantor_membership_id
          AND d.role_id = p_role_id
          AND d.valid_from < COALESCE(p_valid_until, 'infinity'::timestamptz)
          AND (d.valid_until IS NULL OR d.valid_until > v_effective_from)
          AND x.delegation_id IS NULL
    ) THEN
        RAISE EXCEPTION 'an overlapping active delegation already exists'
            USING ERRCODE = '23505';
    END IF;

    INSERT INTO snarg_control.tenant_role_delegations
        (tenant_id, grantor_membership_id, role_id, valid_from, valid_until,
         delegated_by_principal_id, policy_version)
    VALUES
        (v_binding.tenant_id, p_grantor_membership_id, p_role_id,
         v_effective_from, p_valid_until, v_actor_id, v_policy_version)
    RETURNING delegation_id INTO v_delegation_id;

    INSERT INTO snarg_control.authority_audit
        (tenant_id, actor_issuer, actor_subject, event_type, target_type,
         target_id, decision, reason_code, correlation_id, details)
    VALUES
        (v_binding.tenant_id, v_binding.issuer, v_binding.subject_id,
         'role_delegation.created', 'role_delegation',
         v_delegation_id::text, 'change', p_reason_code, p_correlation_id,
         jsonb_build_object('grantor_membership_id', p_grantor_membership_id,
                            'role_id', p_role_id, 'policy_version', v_policy_version));
    RETURN v_delegation_id;
END
$create_delegation$;

ALTER FUNCTION snarg_control.create_role_delegation(bigint,bigint,timestamptz,timestamptz,text,text)
    OWNER TO snarg_role_grant_mutator_owner;
REVOKE ALL ON FUNCTION snarg_control.create_role_delegation(bigint,bigint,timestamptz,timestamptz,text,text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_control.create_role_delegation(bigint,bigint,timestamptz,timestamptz,text,text)
    TO snarg_broker_runtime;

CREATE FUNCTION snarg_control.revoke_role_delegation(
    p_delegation_id bigint,
    p_reason_code text,
    p_correlation_id text
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control, snarg_identity
AS $revoke_delegation$
DECLARE
    v_binding snarg_identity.bindings%ROWTYPE;
    v_actor_id bigint;
    v_delegation snarg_control.tenant_role_delegations%ROWTYPE;
    v_revocation_id bigint;
BEGIN
    IF p_delegation_id IS NULL OR p_reason_code IS NULL
       OR length(p_reason_code) NOT BETWEEN 1 AND 128
       OR p_correlation_id IS NULL OR length(p_correlation_id) NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION 'invalid role delegation revocation arguments'
            USING ERRCODE = '22023';
    END IF;

    SELECT * INTO v_binding
      FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;
    IF NOT FOUND OR v_binding.actor_type <> 'human' THEN
        RAISE EXCEPTION 'verified human transaction identity required'
            USING ERRCODE = '42501';
    END IF;

    SELECT p.principal_id INTO v_actor_id
      FROM snarg_control.principals AS p
     WHERE p.issuer = v_binding.issuer AND p.subject = v_binding.subject_id
       AND p.principal_type = 'human' AND p.status = 'active';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'verified revoker is not an active human principal'
            USING ERRCODE = '42501';
    END IF;

    PERFORM 1 FROM snarg_control.tenant_authority_state
     WHERE tenant_id = v_binding.tenant_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant authority state is missing' USING ERRCODE = '23503';
    END IF;

    SELECT * INTO v_delegation
      FROM snarg_control.tenant_role_delegations
     WHERE delegation_id = p_delegation_id
       AND tenant_id = v_binding.tenant_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'delegation is not in verified tenant scope'
            USING ERRCODE = '42501';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM snarg_control.memberships AS m
         WHERE m.tenant_id = v_binding.tenant_id
           AND m.principal_id = v_actor_id AND m.status = 'active'
           AND m.not_before <= clock_timestamp()
           AND (m.expires_at IS NULL OR m.expires_at > clock_timestamp())
    ) THEN
        RAISE EXCEPTION 'revoker must be an active tenant member'
            USING ERRCODE = '42501';
    END IF;

    IF v_delegation.delegated_by_principal_id <> v_actor_id
       AND NOT snarg_control.authorize_current_operation(
           'tenant.role_grants', 'revoke'
       ) THEN
        RAISE EXCEPTION 'verified actor cannot revoke this delegation'
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO snarg_control.tenant_role_delegation_revocations
        (delegation_id, revoked_by_principal_id, reason_code)
    VALUES
        (v_delegation.delegation_id, v_actor_id, p_reason_code)
    RETURNING delegation_revocation_id INTO v_revocation_id;

    INSERT INTO snarg_control.authority_audit
        (tenant_id, actor_issuer, actor_subject, event_type, target_type,
         target_id, decision, reason_code, correlation_id, details)
    VALUES
        (v_binding.tenant_id, v_binding.issuer, v_binding.subject_id,
         'role_delegation.revoked', 'role_delegation',
         v_delegation.delegation_id::text, 'change', p_reason_code, p_correlation_id,
         jsonb_build_object('delegation_revocation_id', v_revocation_id,
                            'grantor_membership_id', v_delegation.grantor_membership_id,
                            'role_id', v_delegation.role_id));
    RETURN v_revocation_id;
END
$revoke_delegation$;

ALTER FUNCTION snarg_control.revoke_role_delegation(bigint,text,text)
    OWNER TO snarg_role_grant_mutator_owner;
REVOKE ALL ON FUNCTION snarg_control.revoke_role_delegation(bigint,text,text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_control.revoke_role_delegation(bigint,text,text)
    TO snarg_broker_runtime;
COMMIT;
