-- Transaction-bound membership provisioning API.
-- The target principal must already exist; this API never creates a first
-- principal or bootstraps an administrator. It is owner-callable only.
SET LOCAL ROLE snarg_control_owner;

CREATE FUNCTION snarg_control.provision_current_tenant_membership_v1(
    p_target_issuer text,
    p_target_subject text,
    p_target_principal_type text,
    p_not_before timestamptz,
    p_expires_at timestamptz,
    p_correlation_id uuid,
    p_request_id text DEFAULT NULL
)
RETURNS TABLE (
    allowed boolean,
    reason_code text,
    membership_id bigint,
    decision_uuid uuid,
    authorization_epoch bigint
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control, snarg_identity
AS $fn$
DECLARE
    v_binding record;
    v_actor_principal_id bigint;
    v_actor_principal_type text;
    v_actor_principal_status text;
    v_target_principal_id bigint;
    v_target_principal_type text;
    v_target_principal_status text;
    v_actor_type text;
    v_actor_membership_id bigint;
    v_actor_membership_status text;
    v_actor_membership_version bigint;
    v_actor_not_before timestamptz;
    v_actor_expires_at timestamptz;
    v_existing_target_membership bigint;
    v_tenant_status text;
    v_catalogue_version bigint;
    v_authorization_epoch bigint;
    v_has_permission boolean := false;
    v_allowed boolean := false;
    v_reason text;
    v_now timestamptz;
    v_decision_id bigint;
    v_decision_uuid uuid;
    v_new_membership_id bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'membership provisioning requires READ COMMITTED isolation'
            USING ERRCODE = '25001';
    END IF;
    IF p_target_issuer IS NULL OR octet_length(p_target_issuer) NOT BETWEEN 1 AND 512
       OR p_target_subject IS NULL OR octet_length(p_target_subject) NOT BETWEEN 1 AND 512
       OR p_target_principal_type IS NULL
       OR p_target_principal_type NOT IN ('human', 'service', 'worker')
       OR p_correlation_id IS NULL
       OR (p_request_id IS NOT NULL AND octet_length(p_request_id) NOT BETWEEN 1 AND 160)
       OR (p_not_before IS NOT NULL AND p_expires_at IS NOT NULL AND p_expires_at <= p_not_before) THEN
        RAISE EXCEPTION 'invalid membership provisioning request'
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
    IF v_binding.membership_version !~ '^(0|[1-9][0-9]*)$'
       OR v_binding.membership_version::numeric < 1
       OR v_binding.membership_version::numeric > 9223372036854775807 THEN
        RAISE EXCEPTION 'verified membership version is invalid'
            USING ERRCODE = '22000';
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

    -- Lock every involved principal in primary-key order before tenant locks.
    PERFORM p.principal_id
      FROM snarg_control.principals AS p
     WHERE (p.issuer = v_binding.issuer AND p.subject = v_binding.subject_id)
        OR (p.issuer = p_target_issuer AND p.subject = p_target_subject)
     ORDER BY p.principal_id
     FOR UPDATE;
    SELECT p.principal_id, p.principal_type, p.status
      INTO v_actor_principal_id, v_actor_principal_type, v_actor_principal_status
      FROM snarg_control.principals AS p
     WHERE p.issuer = v_binding.issuer AND p.subject = v_binding.subject_id;
    SELECT p.principal_id, p.principal_type, p.status
      INTO v_target_principal_id, v_target_principal_type, v_target_principal_status
      FROM snarg_control.principals AS p
     WHERE p.issuer = p_target_issuer AND p.subject = p_target_subject;

    SELECT t.status
      INTO v_tenant_status
      FROM snarg_control.tenants AS t
     WHERE t.tenant_id = v_binding.tenant_id
     FOR UPDATE;

    IF v_actor_principal_id IS NOT NULL THEN
        PERFORM m.membership_id
          FROM snarg_control.memberships AS m
         WHERE m.tenant_id = v_binding.tenant_id
           AND m.principal_id IN (v_actor_principal_id, v_target_principal_id)
         ORDER BY m.membership_id
         FOR UPDATE;
        SELECT m.membership_id, m.status, m.membership_version, m.not_before, m.expires_at
          INTO v_actor_membership_id, v_actor_membership_status,
               v_actor_membership_version, v_actor_not_before, v_actor_expires_at
          FROM snarg_control.memberships AS m
         WHERE m.tenant_id = v_binding.tenant_id
           AND m.principal_id = v_actor_principal_id
         ORDER BY (m.status IN ('active', 'suspended')) DESC, m.membership_id DESC
         LIMIT 1;
    END IF;
    SELECT m.membership_id
      INTO v_existing_target_membership
      FROM snarg_control.memberships AS m
     WHERE m.tenant_id = v_binding.tenant_id
       AND m.principal_id = v_target_principal_id
       AND m.status IN ('active', 'suspended')
     ORDER BY m.membership_id DESC
     LIMIT 1;

    SELECT c.catalogue_version
      INTO STRICT v_catalogue_version
      FROM snarg_control.catalogue_state AS c
     WHERE c.singleton
     FOR SHARE;

    IF v_actor_membership_id IS NOT NULL THEN
        PERFORM 1
          FROM snarg_control.membership_roles AS mr
         WHERE mr.tenant_id = v_binding.tenant_id
           AND mr.membership_id = v_actor_membership_id
         ORDER BY mr.role_id
         FOR SHARE;
        PERFORM 1
          FROM snarg_control.membership_roles AS mr
          JOIN snarg_control.roles AS r ON r.role_id = mr.role_id
          JOIN snarg_control.role_permissions AS rp ON rp.role_id = r.role_id
          JOIN snarg_control.permissions AS p ON p.permission_id = rp.permission_id
         WHERE mr.tenant_id = v_binding.tenant_id
           AND mr.membership_id = v_actor_membership_id
           AND mr.revoked_at IS NULL
           AND r.status = 'active'
           AND p.status = 'active'
           AND p.resource_key = 'tenant.memberships'
           AND p.action_key = 'provision'
         ORDER BY mr.role_id, p.permission_id, rp.role_id, rp.permission_id
         FOR SHARE OF mr, r, rp, p;
        SELECT EXISTS (
            SELECT 1
              FROM snarg_control.membership_roles AS mr
              JOIN snarg_control.roles AS r ON r.role_id = mr.role_id
              JOIN snarg_control.role_permissions AS rp ON rp.role_id = r.role_id
              JOIN snarg_control.permissions AS p ON p.permission_id = rp.permission_id
             WHERE mr.tenant_id = v_binding.tenant_id
               AND mr.membership_id = v_actor_membership_id
               AND mr.revoked_at IS NULL
               AND r.status = 'active'
               AND p.status = 'active'
               AND p.resource_key = 'tenant.memberships'
               AND p.action_key = 'provision'
        ) INTO v_has_permission;
    END IF;

    SELECT s.authorization_epoch
      INTO STRICT v_authorization_epoch
      FROM snarg_control.tenant_authority_state AS s
     WHERE s.tenant_id = v_binding.tenant_id
     FOR UPDATE;

    v_now := clock_timestamp();
    v_reason := CASE
        WHEN v_binding.operation_scope <> 'tenant.memberships.provision' THEN 'scope_mismatch'
        WHEN v_actor_principal_id IS NULL THEN 'unknown_principal'
        WHEN v_actor_principal_status <> 'active' THEN 'inactive_principal'
        WHEN v_actor_principal_type <> v_actor_type THEN 'actor_type_mismatch'
        WHEN v_tenant_status IS DISTINCT FROM 'active' THEN 'inactive_tenant'
        WHEN v_actor_membership_id IS NULL THEN 'missing_membership'
        WHEN v_actor_membership_status <> 'active' THEN 'inactive_membership'
        WHEN v_actor_not_before > v_now THEN 'membership_not_yet_valid'
        WHEN v_actor_expires_at IS NOT NULL AND v_actor_expires_at <= v_now THEN 'membership_expired'
        WHEN v_actor_membership_version::numeric <> v_binding.membership_version::numeric
            THEN 'membership_version_mismatch'
        WHEN NOT v_has_permission THEN 'permission_denied'
        WHEN v_target_principal_id IS NULL THEN 'unknown_target_principal'
        WHEN v_target_principal_status <> 'active' THEN 'inactive_target_principal'
        WHEN v_target_principal_type <> p_target_principal_type THEN 'target_actor_type_mismatch'
        WHEN v_existing_target_membership IS NOT NULL THEN 'membership_already_exists'
        WHEN v_authorization_epoch = 9223372036854775807 THEN 'authorization_epoch_exhausted'
        ELSE NULL
    END;
    v_allowed := v_reason IS NULL;
    IF v_allowed THEN v_reason := 'policy_allow'; END IF;

    INSERT INTO snarg_control.authorization_decisions (
        backend_pid, transaction_id, consumed_challenge_id,
        assertion_decision_id, trust_anchor_id, trust_anchor_record_version,
        tenant_id, principal_id, membership_id, membership_version,
        current_membership_version, actor_issuer, actor_subject, actor_type,
        resource_key, action_key, allowed, reason_code, authorization_epoch,
        catalogue_version, correlation_id, request_id
    )
    VALUES (
        v_binding.backend_pid, v_binding.transaction_id,
        v_binding.consumed_challenge_id, v_binding.assertion_decision_id,
        v_binding.trust_anchor_id, v_binding.trust_anchor_record_version,
        v_binding.tenant_id, v_actor_principal_id, v_actor_membership_id,
        v_binding.membership_version::bigint, v_actor_membership_version,
        v_binding.issuer, v_binding.subject_id, v_actor_type,
        'tenant.memberships', 'provision', v_allowed, v_reason,
        v_authorization_epoch, v_catalogue_version, p_correlation_id, p_request_id
    )
    RETURNING decision_id, authorization_decisions.decision_uuid
         INTO v_decision_id, v_decision_uuid;

    IF v_allowed THEN
        INSERT INTO snarg_control.memberships (
            tenant_id, principal_id, status, not_before, expires_at
        )
        VALUES (
            v_binding.tenant_id, v_target_principal_id, 'active',
            COALESCE(p_not_before, v_now), p_expires_at
        )
        RETURNING snarg_control.memberships.membership_id INTO v_new_membership_id;

        UPDATE snarg_control.tenant_authority_state AS state
           SET authorization_epoch = state.authorization_epoch + 1,
               updated_at = clock_timestamp()
         WHERE state.tenant_id = v_binding.tenant_id;

        INSERT INTO snarg_control.authority_audit (
            tenant_id, backend_pid, transaction_id, consumed_challenge_id,
            assertion_decision_id, trust_anchor_id, trust_anchor_record_version,
            actor_issuer, actor_subject, actor_type, event_type, target_type,
            target_id, decision, reason_code, correlation_id, details
        )
        VALUES (
            v_binding.tenant_id, v_binding.backend_pid, v_binding.transaction_id,
            v_binding.consumed_challenge_id, v_binding.assertion_decision_id,
            v_binding.trust_anchor_id, v_binding.trust_anchor_record_version,
            v_binding.issuer, v_binding.subject_id, v_actor_type,
            'membership.provisioned', 'membership', v_new_membership_id::text,
            'change', 'policy_allow', p_correlation_id,
            jsonb_build_object(
                'decision_uuid', v_decision_uuid,
                'target_issuer', p_target_issuer,
                'target_subject', p_target_subject,
                'target_principal_id', v_target_principal_id,
                'authorization_epoch', v_authorization_epoch + 1
            )
        );
    END IF;

    RETURN QUERY SELECT
        v_allowed, v_reason, v_new_membership_id, v_decision_uuid,
        CASE WHEN v_allowed THEN v_authorization_epoch + 1 ELSE v_authorization_epoch END;
END
$fn$;

REVOKE ALL ON FUNCTION snarg_control.provision_current_tenant_membership_v1(
    text, text, text, timestamptz, timestamptz, uuid, text
) FROM PUBLIC;

COMMENT ON FUNCTION snarg_control.provision_current_tenant_membership_v1(
    text, text, text, timestamptz, timestamptz, uuid, text
) IS
    'Owner-controlled membership provisioning from the current verifier binding; target principal must pre-exist; no runtime EXECUTE grant.';

RESET ROLE;
