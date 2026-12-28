-- Transaction-bound production authorization decision API.
-- The API is owner-controlled and deliberately receives no runtime EXECUTE
-- grant in this migration. It reads only the verifier-owned binding for this
-- backend and top-level xid8, then records the decision and mandatory audit.
SET LOCAL ROLE snarg_control_owner;

ALTER TABLE snarg_control.memberships
    ADD COLUMN membership_version bigint NOT NULL DEFAULT 1
        CHECK (membership_version > 0);

ALTER TABLE snarg_control.authorization_decisions
    ADD COLUMN membership_version bigint NOT NULL
        CHECK (membership_version > 0),
    ADD COLUMN current_membership_version bigint
        CHECK (current_membership_version IS NULL OR current_membership_version > 0);

CREATE OR REPLACE FUNCTION snarg_control.record_authorization_decision_audit()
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
            'membership_version', NEW.membership_version,
            'current_membership_version', NEW.current_membership_version,
            'authorization_epoch', NEW.authorization_epoch,
            'catalogue_version', NEW.catalogue_version,
            'request_id', NEW.request_id
        )
    );
    RETURN NEW;
END
$fn$;

CREATE FUNCTION snarg_control.authorize_current_operation_v1(
    p_resource_key text,
    p_action_key text,
    p_correlation_id uuid,
    p_request_id text DEFAULT NULL
)
RETURNS TABLE (
    allowed boolean,
    reason_code text,
    decision_uuid uuid,
    authorization_epoch bigint,
    catalogue_version bigint
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control, snarg_identity
AS $fn$
DECLARE
    v_binding record;
    v_principal_id bigint;
    v_principal_type text;
    v_principal_status text;
    v_tenant_status text;
    v_membership_id bigint;
    v_membership_status text;
    v_membership_version bigint;
    v_not_before timestamptz;
    v_expires_at timestamptz;
    v_authorization_epoch bigint;
    v_catalogue_version bigint;
    v_actor_type text;
    v_reason text;
    v_allowed boolean := false;
    v_has_permission boolean := false;
    v_now timestamptz;
    v_decision_uuid uuid;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'tenant authorization requires READ COMMITTED isolation'
            USING ERRCODE = '25001';
    END IF;
    IF p_resource_key IS NULL
       OR p_resource_key !~ '^[a-z][a-z0-9_.:-]{0,127}$'
       OR p_action_key IS NULL
       OR p_action_key !~ '^[a-z][a-z0-9_.:-]{0,127}$'
       OR p_correlation_id IS NULL
       OR (p_request_id IS NOT NULL AND octet_length(p_request_id) NOT BETWEEN 1 AND 160) THEN
        RAISE EXCEPTION 'invalid authorization request'
            USING ERRCODE = '22023';
    END IF;

    SELECT b.*
      INTO v_binding
      FROM snarg_identity.verified_tenant_assertion_bindings AS b
     WHERE b.backend_pid = pg_backend_pid()
       AND b.transaction_id = pg_current_xact_id();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'verified transaction-bound identity is required'
            USING ERRCODE = '42501';
    END IF;

    v_actor_type := CASE v_binding.actor_type
        WHEN 1 THEN 'human'
        WHEN 2 THEN 'service'
        WHEN 3 THEN 'worker'
        ELSE NULL
    END;
    IF v_actor_type IS NULL THEN
        RAISE EXCEPTION 'verified actor type is unsupported'
            USING ERRCODE = '42501';
    END IF;
    IF v_binding.membership_version !~ '^(0|[1-9][0-9]*)
        RAISE EXCEPTION 'verified membership version is invalid'
            USING ERRCODE = '22000';
    END IF;

    -- Canonical lock order: principal, tenant, membership, catalogue
    -- singleton, catalogue source rows, then tenant authority state.
    SELECT p.principal_id, p.principal_type, p.status
      INTO v_principal_id, v_principal_type, v_principal_status
      FROM snarg_control.principals AS p
     WHERE p.issuer = v_binding.issuer
       AND p.subject = v_binding.subject_id
     FOR SHARE;

    SELECT t.status
      INTO v_tenant_status
      FROM snarg_control.tenants AS t
     WHERE t.tenant_id = v_binding.tenant_id
     FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'verified tenant does not exist'
            USING ERRCODE = '42501';
    END IF;

    IF v_principal_id IS NOT NULL THEN
        SELECT m.membership_id, m.status, m.membership_version,
               m.not_before, m.expires_at
          INTO v_membership_id, v_membership_status, v_membership_version,
               v_not_before, v_expires_at
          FROM snarg_control.memberships AS m
         WHERE m.tenant_id = v_binding.tenant_id
           AND m.principal_id = v_principal_id
         ORDER BY (m.status IN ('active', 'suspended')) DESC,
                  m.membership_id DESC
         LIMIT 1
         FOR SHARE;
    END IF;

    SELECT c.catalogue_version
      INTO STRICT v_catalogue_version
      FROM snarg_control.catalogue_state AS c
     WHERE c.singleton
     FOR SHARE;

    -- Membership-role assignments are locked only after the catalogue
    -- singleton, matching the shared catalogue/assignment mutation order.
    IF v_membership_id IS NOT NULL THEN
        PERFORM 1
          FROM snarg_control.membership_roles AS mr
         WHERE mr.tenant_id = v_binding.tenant_id
           AND mr.membership_id = v_membership_id
         ORDER BY mr.role_id
         FOR SHARE;
    END IF;

    -- Lock exact catalogue source rows after the singleton. The final
    -- EXISTS below is evaluated only after these locks are held.
    IF v_membership_id IS NOT NULL THEN
        PERFORM 1
          FROM snarg_control.membership_roles AS mr
          JOIN snarg_control.roles AS r ON r.role_id = mr.role_id
          JOIN snarg_control.role_permissions AS rp ON rp.role_id = r.role_id
          JOIN snarg_control.permissions AS p ON p.permission_id = rp.permission_id
         WHERE mr.tenant_id = v_binding.tenant_id
           AND mr.membership_id = v_membership_id
           AND mr.revoked_at IS NULL
           AND p.resource_key = p_resource_key
           AND p.action_key = p_action_key
         ORDER BY r.role_id, p.permission_id, rp.role_id, rp.permission_id
         FOR SHARE OF mr, r, rp, p;
    END IF;

    SELECT s.authorization_epoch
      INTO STRICT v_authorization_epoch
      FROM snarg_control.tenant_authority_state AS s
     WHERE s.tenant_id = v_binding.tenant_id
     FOR SHARE;

    v_now := clock_timestamp();
    v_reason := CASE
        WHEN v_principal_id IS NULL THEN 'unknown_principal'
        WHEN v_principal_status <> 'active' THEN 'inactive_principal'
        WHEN v_principal_type <> v_actor_type THEN 'actor_type_mismatch'
        WHEN v_tenant_status <> 'active' THEN 'inactive_tenant'
        WHEN v_membership_id IS NULL THEN 'missing_membership'
        WHEN v_membership_status <> 'active' THEN 'inactive_membership'
        WHEN v_not_before > v_now THEN 'membership_not_yet_valid'
        WHEN v_expires_at IS NOT NULL AND v_expires_at <= v_now THEN 'membership_expired'
        WHEN v_membership_version::numeric <> v_binding.membership_version::numeric
            THEN 'membership_version_mismatch'
        WHEN v_binding.operation_scope <> (p_resource_key || '.' || p_action_key)
            THEN 'scope_mismatch'
        ELSE NULL
    END;

    IF v_reason IS NULL THEN
        SELECT EXISTS (
            SELECT 1
              FROM snarg_control.membership_roles AS mr
              JOIN snarg_control.roles AS r ON r.role_id = mr.role_id
              JOIN snarg_control.role_permissions AS rp ON rp.role_id = r.role_id
              JOIN snarg_control.permissions AS p ON p.permission_id = rp.permission_id
             WHERE mr.tenant_id = v_binding.tenant_id
               AND mr.membership_id = v_membership_id
               AND mr.revoked_at IS NULL
               AND r.status = 'active'
               AND p.status = 'active'
               AND p.resource_key = p_resource_key
               AND p.action_key = p_action_key
        ) INTO v_has_permission;
        IF v_has_permission THEN
            v_allowed := true;
            v_reason := 'policy_allow';
        ELSE
            v_reason := 'permission_denied';
        END IF;
    END IF;

    INSERT INTO snarg_control.authorization_decisions (
        backend_pid, transaction_id, consumed_challenge_id,
        assertion_decision_id, trust_anchor_id, trust_anchor_record_version,
        tenant_id, principal_id, membership_id, membership_version,
        current_membership_version, actor_issuer, actor_subject, actor_type, resource_key, action_key,
        allowed, reason_code, authorization_epoch, catalogue_version,
        correlation_id, request_id
    )
    VALUES (
        v_binding.backend_pid, v_binding.transaction_id,
        v_binding.consumed_challenge_id, v_binding.assertion_decision_id,
        v_binding.trust_anchor_id, v_binding.trust_anchor_record_version,
        v_binding.tenant_id, v_principal_id, v_membership_id,
        v_binding.membership_version::bigint, v_membership_version,
        v_binding.issuer, v_binding.subject_id, v_actor_type,
        p_resource_key, p_action_key, v_allowed, v_reason,
        v_authorization_epoch, v_catalogue_version,
        p_correlation_id, p_request_id
    )
    RETURNING authorization_decisions.decision_uuid INTO v_decision_uuid;

    RETURN QUERY SELECT
        v_allowed, v_reason, v_decision_uuid,
        v_authorization_epoch, v_catalogue_version;
END
$fn$;

REVOKE ALL ON FUNCTION snarg_control.authorize_current_operation_v1(
    text, text, uuid, text
) FROM PUBLIC;

COMMENT ON FUNCTION snarg_control.authorize_current_operation_v1(text, text, uuid, text) IS
    'Owner-controlled authorization decision from the current verifier binding; no runtime EXECUTE grant until PG16/17 adversarial acceptance is complete.';

RESET ROLE;

       OR v_binding.membership_version::numeric < 1
       OR v_binding.membership_version::numeric > 9223372036854775807 THEN
        RAISE EXCEPTION 'verified membership version is invalid'
            USING ERRCODE = '22000';
    END IF;

    -- Canonical lock order: principal, tenant, membership, catalogue
    -- singleton, catalogue source rows, then tenant authority state.
    SELECT p.principal_id, p.principal_type, p.status
      INTO v_principal_id, v_principal_type, v_principal_status
      FROM snarg_control.principals AS p
     WHERE p.issuer = v_binding.issuer
       AND p.subject = v_binding.subject_id
     FOR SHARE;

    SELECT t.status
      INTO v_tenant_status
      FROM snarg_control.tenants AS t
     WHERE t.tenant_id = v_binding.tenant_id
     FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'verified tenant does not exist'
            USING ERRCODE = '42501';
    END IF;

    IF v_principal_id IS NOT NULL THEN
        SELECT m.membership_id, m.status, m.membership_version,
               m.not_before, m.expires_at
          INTO v_membership_id, v_membership_status, v_membership_version,
               v_not_before, v_expires_at
          FROM snarg_control.memberships AS m
         WHERE m.tenant_id = v_binding.tenant_id
           AND m.principal_id = v_principal_id
         ORDER BY (m.status IN ('active', 'suspended')) DESC,
                  m.membership_id DESC
         LIMIT 1
         FOR SHARE;
    END IF;

    SELECT c.catalogue_version
      INTO STRICT v_catalogue_version
      FROM snarg_control.catalogue_state AS c
     WHERE c.singleton
     FOR SHARE;

    -- Membership-role assignments are locked only after the catalogue
    -- singleton, matching the shared catalogue/assignment mutation order.
    IF v_membership_id IS NOT NULL THEN
        PERFORM 1
          FROM snarg_control.membership_roles AS mr
         WHERE mr.tenant_id = v_binding.tenant_id
           AND mr.membership_id = v_membership_id
         ORDER BY mr.role_id
         FOR SHARE;
    END IF;

    -- Lock exact catalogue source rows after the singleton. The final
    -- EXISTS below is evaluated only after these locks are held.
    IF v_membership_id IS NOT NULL THEN
        PERFORM 1
          FROM snarg_control.membership_roles AS mr
          JOIN snarg_control.roles AS r ON r.role_id = mr.role_id
          JOIN snarg_control.role_permissions AS rp ON rp.role_id = r.role_id
          JOIN snarg_control.permissions AS p ON p.permission_id = rp.permission_id
         WHERE mr.tenant_id = v_binding.tenant_id
           AND mr.membership_id = v_membership_id
           AND mr.revoked_at IS NULL
           AND p.resource_key = p_resource_key
           AND p.action_key = p_action_key
         ORDER BY r.role_id, p.permission_id, rp.role_id, rp.permission_id
         FOR SHARE OF mr, r, rp, p;
    END IF;

    SELECT s.authorization_epoch
      INTO STRICT v_authorization_epoch
      FROM snarg_control.tenant_authority_state AS s
     WHERE s.tenant_id = v_binding.tenant_id
     FOR SHARE;

    v_now := clock_timestamp();
    v_reason := CASE
        WHEN v_principal_id IS NULL THEN 'unknown_principal'
        WHEN v_principal_status <> 'active' THEN 'inactive_principal'
        WHEN v_principal_type <> v_actor_type THEN 'actor_type_mismatch'
        WHEN v_tenant_status <> 'active' THEN 'inactive_tenant'
        WHEN v_membership_id IS NULL THEN 'missing_membership'
        WHEN v_membership_status <> 'active' THEN 'inactive_membership'
        WHEN v_not_before > v_now THEN 'membership_not_yet_valid'
        WHEN v_expires_at IS NOT NULL AND v_expires_at <= v_now THEN 'membership_expired'
        WHEN v_membership_version::numeric <> v_binding.membership_version::numeric
            THEN 'membership_version_mismatch'
        WHEN v_binding.operation_scope <> (p_resource_key || '.' || p_action_key)
            THEN 'scope_mismatch'
        ELSE NULL
    END;

    IF v_reason IS NULL THEN
        SELECT EXISTS (
            SELECT 1
              FROM snarg_control.membership_roles AS mr
              JOIN snarg_control.roles AS r ON r.role_id = mr.role_id
              JOIN snarg_control.role_permissions AS rp ON rp.role_id = r.role_id
              JOIN snarg_control.permissions AS p ON p.permission_id = rp.permission_id
             WHERE mr.tenant_id = v_binding.tenant_id
               AND mr.membership_id = v_membership_id
               AND mr.revoked_at IS NULL
               AND r.status = 'active'
               AND p.status = 'active'
               AND p.resource_key = p_resource_key
               AND p.action_key = p_action_key
        ) INTO v_has_permission;
        IF v_has_permission THEN
            v_allowed := true;
            v_reason := 'policy_allow';
        ELSE
            v_reason := 'permission_denied';
        END IF;
    END IF;

    INSERT INTO snarg_control.authorization_decisions (
        backend_pid, transaction_id, consumed_challenge_id,
        assertion_decision_id, trust_anchor_id, trust_anchor_record_version,
        tenant_id, principal_id, membership_id, membership_version,
        current_membership_version, actor_issuer, actor_subject, actor_type, resource_key, action_key,
        allowed, reason_code, authorization_epoch, catalogue_version,
        correlation_id, request_id
    )
    VALUES (
        v_binding.backend_pid, v_binding.transaction_id,
        v_binding.consumed_challenge_id, v_binding.assertion_decision_id,
        v_binding.trust_anchor_id, v_binding.trust_anchor_record_version,
        v_binding.tenant_id, v_principal_id, v_membership_id,
        v_binding.membership_version::bigint, v_membership_version,
        v_binding.issuer, v_binding.subject_id, v_actor_type,
        p_resource_key, p_action_key, v_allowed, v_reason,
        v_authorization_epoch, v_catalogue_version,
        p_correlation_id, p_request_id
    )
    RETURNING authorization_decisions.decision_uuid INTO v_decision_uuid;

    RETURN QUERY SELECT
        v_allowed, v_reason, v_decision_uuid,
        v_authorization_epoch, v_catalogue_version;
END
$fn$;

REVOKE ALL ON FUNCTION snarg_control.authorize_current_operation_v1(
    text, text, uuid, text
) FROM PUBLIC;

COMMENT ON FUNCTION snarg_control.authorize_current_operation_v1(text, text, uuid, text) IS
    'Owner-controlled authorization decision from the current verifier binding; no runtime EXECUTE grant until PG16/17 adversarial acceptance is complete.';

RESET ROLE;
