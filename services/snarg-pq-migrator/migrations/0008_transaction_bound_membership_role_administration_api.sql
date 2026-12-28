-- Transaction-bound, delegated membership-role grant/revocation API.
-- Re-grants create a new immutable assignment episode; revoked rows are retained.
SET LOCAL ROLE snarg_control_owner;

ALTER TABLE snarg_control.membership_roles
    ADD COLUMN assignment_id bigint GENERATED ALWAYS AS IDENTITY;
ALTER TABLE snarg_control.membership_roles
    DROP CONSTRAINT membership_roles_pkey;
ALTER TABLE snarg_control.membership_roles
    ADD CONSTRAINT membership_roles_pkey PRIMARY KEY (assignment_id);
CREATE UNIQUE INDEX membership_roles_one_active_assignment_uq
    ON snarg_control.membership_roles (tenant_id, membership_id, role_id)
    WHERE revoked_at IS NULL;

CREATE FUNCTION snarg_control.manage_current_membership_role_v1(
    p_target_issuer text,
    p_target_subject text,
    p_role_key text,
    p_operation text,
    p_correlation_id uuid,
    p_request_id text DEFAULT NULL
)
RETURNS TABLE (
    allowed boolean,
    reason_code text,
    assignment_id bigint,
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
    v_actor_id bigint;
    v_actor_type text;
    v_actor_principal_type text;
    v_actor_status text;
    v_target_id bigint;
    v_target_status text;
    v_actor_membership_id bigint;
    v_actor_membership_status text;
    v_actor_membership_version bigint;
    v_actor_not_before timestamptz;
    v_actor_expires_at timestamptz;
    v_target_membership_id bigint;
    v_target_membership_status text;
    v_target_membership_version bigint;
    v_target_assignment_id bigint;
    v_target_assignment_revoked_at timestamptz;
    v_target_role_id bigint;
    v_tenant_status text;
    v_catalogue_version bigint;
    v_epoch bigint;
    v_has_permission boolean := false;
    v_allowed boolean := false;
    v_reason text;
    v_now timestamptz;
    v_decision_id bigint;
    v_decision_uuid uuid;
    v_result_assignment_id bigint;
    v_resource text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'membership-role administration requires READ COMMITTED'
            USING ERRCODE = '25001';
    END IF;
    IF p_target_issuer IS NULL OR octet_length(p_target_issuer) NOT BETWEEN 1 AND 512
       OR p_target_subject IS NULL OR octet_length(p_target_subject) NOT BETWEEN 1 AND 512
       OR p_role_key IS NULL OR p_role_key !~ '^[a-z][a-z0-9_.:-]{0,95}$'
       OR p_operation NOT IN ('grant', 'revoke')
       OR p_correlation_id IS NULL
       OR (p_request_id IS NOT NULL AND octet_length(p_request_id) NOT BETWEEN 1 AND 160) THEN
        RAISE EXCEPTION 'invalid membership-role administration request'
            USING ERRCODE = '22023';
    END IF;

    SELECT b.* INTO v_binding
      FROM snarg_identity.verified_tenant_assertion_bindings b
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
        WHEN 1 THEN 'human' WHEN 2 THEN 'service' WHEN 3 THEN 'worker'
        ELSE NULL END;
    IF v_actor_type IS NULL THEN
        RAISE EXCEPTION 'verified actor type is unsupported' USING ERRCODE = '42501';
    END IF;
    v_resource := 'tenant.membership_roles';

    -- Lock principals in stable primary-key order, then tenant, then memberships.
    PERFORM p.principal_id
      FROM snarg_control.principals p
     WHERE (p.issuer = v_binding.issuer AND p.subject = v_binding.subject_id)
        OR (p.issuer = p_target_issuer AND p.subject = p_target_subject)
     ORDER BY p.principal_id
     FOR UPDATE;
    SELECT p.principal_id, p.principal_type, p.status
      INTO v_actor_id, v_actor_principal_type, v_actor_status
      FROM snarg_control.principals p
     WHERE p.issuer = v_binding.issuer AND p.subject = v_binding.subject_id;
    SELECT p.principal_id, p.status
      INTO v_target_id, v_target_status
      FROM snarg_control.principals p
     WHERE p.issuer = p_target_issuer AND p.subject = p_target_subject;

    SELECT t.status INTO v_tenant_status
      FROM snarg_control.tenants t
     WHERE t.tenant_id = v_binding.tenant_id
     FOR UPDATE;

    IF v_actor_id IS NOT NULL THEN
        PERFORM m.membership_id
          FROM snarg_control.memberships m
         WHERE m.tenant_id = v_binding.tenant_id
           AND m.principal_id IN (v_actor_id, v_target_id)
         ORDER BY m.membership_id
         FOR UPDATE;
        SELECT m.membership_id, m.status, m.membership_version, m.not_before, m.expires_at
          INTO v_actor_membership_id, v_actor_membership_status,
               v_actor_membership_version, v_actor_not_before, v_actor_expires_at
          FROM snarg_control.memberships m
         WHERE m.tenant_id = v_binding.tenant_id AND m.principal_id = v_actor_id
         ORDER BY (m.status IN ('active','suspended')) DESC, m.membership_id DESC
         LIMIT 1;
        SELECT m.membership_id, m.status, m.membership_version
          INTO v_target_membership_id, v_target_membership_status, v_target_membership_version
          FROM snarg_control.memberships m
         WHERE m.tenant_id = v_binding.tenant_id AND m.principal_id = v_target_id
           AND m.status IN ('active','suspended')
         ORDER BY m.membership_id DESC LIMIT 1;
    END IF;

    SELECT c.catalogue_version INTO STRICT v_catalogue_version
      FROM snarg_control.catalogue_state c WHERE c.singleton FOR SHARE;

    -- Assignment locks follow the catalogue singleton; source rows follow assignments.
    SELECT r.role_id INTO v_target_role_id
      FROM snarg_control.roles r
     WHERE r.role_key = p_role_key;

    PERFORM mr.assignment_id
      FROM snarg_control.membership_roles mr
     WHERE mr.tenant_id = v_binding.tenant_id
       AND mr.membership_id IN (v_actor_membership_id, v_target_membership_id)
     ORDER BY mr.membership_id, mr.role_id, mr.assignment_id
     FOR UPDATE;

    IF v_target_membership_id IS NOT NULL AND v_target_role_id IS NOT NULL THEN
        SELECT mr.assignment_id, mr.revoked_at
          INTO v_target_assignment_id, v_target_assignment_revoked_at
          FROM snarg_control.membership_roles mr
         WHERE mr.tenant_id = v_binding.tenant_id
           AND mr.membership_id = v_target_membership_id
           AND mr.role_id = v_target_role_id
           AND (p_operation = 'grant' OR mr.revoked_at IS NULL)
         ORDER BY mr.assignment_id DESC
         LIMIT 1;
    END IF;

    IF v_target_role_id IS NOT NULL THEN
        PERFORM r.role_id FROM snarg_control.roles r
         WHERE r.role_id = v_target_role_id FOR SHARE;
    END IF;

    PERFORM 1
      FROM snarg_control.membership_roles mr
      JOIN snarg_control.roles r ON r.role_id = mr.role_id
      JOIN snarg_control.role_permissions rp ON rp.role_id = r.role_id
      JOIN snarg_control.permissions p ON p.permission_id = rp.permission_id
     WHERE mr.tenant_id = v_binding.tenant_id
       AND mr.membership_id = v_actor_membership_id
       AND mr.revoked_at IS NULL
       AND r.status = 'active' AND p.status = 'active'
       AND p.resource_key = v_resource AND p.action_key = p_operation
     ORDER BY mr.assignment_id, r.role_id, p.permission_id
     FOR SHARE OF mr, r, rp, p;
    SELECT EXISTS (
        SELECT 1
          FROM snarg_control.membership_roles mr
          JOIN snarg_control.roles r ON r.role_id = mr.role_id
          JOIN snarg_control.role_permissions rp ON rp.role_id = r.role_id
          JOIN snarg_control.permissions p ON p.permission_id = rp.permission_id
         WHERE mr.tenant_id = v_binding.tenant_id
           AND mr.membership_id = v_actor_membership_id
           AND mr.revoked_at IS NULL
           AND r.status = 'active' AND p.status = 'active'
           AND p.resource_key = v_resource AND p.action_key = p_operation
    ) INTO v_has_permission;

    SELECT s.authorization_epoch INTO STRICT v_epoch
      FROM snarg_control.tenant_authority_state s
     WHERE s.tenant_id = v_binding.tenant_id FOR UPDATE;

    v_now := clock_timestamp();
    v_reason := CASE
        WHEN v_binding.operation_scope <> (v_resource || '.' || p_operation) THEN 'scope_mismatch'
        WHEN v_actor_id IS NULL THEN 'unknown_principal'
        WHEN v_actor_status <> 'active' THEN 'inactive_principal'
        WHEN v_actor_principal_type <> v_actor_type THEN 'actor_type_mismatch'
        WHEN v_tenant_status IS DISTINCT FROM 'active' THEN 'inactive_tenant'
        WHEN v_actor_membership_id IS NULL THEN 'missing_membership'
        WHEN v_actor_membership_status <> 'active' THEN 'inactive_membership'
        WHEN v_actor_not_before > v_now THEN 'membership_not_yet_valid'
        WHEN v_actor_expires_at IS NOT NULL AND v_actor_expires_at <= v_now THEN 'membership_expired'
        WHEN v_actor_membership_version::numeric <> v_binding.membership_version::numeric THEN 'membership_version_mismatch'
        WHEN NOT v_has_permission THEN 'permission_denied'
        WHEN v_target_id IS NULL THEN 'unknown_target_principal'
        WHEN v_target_status <> 'active' THEN 'inactive_target_principal'
        WHEN v_target_membership_id IS NULL OR v_target_membership_status <> 'active' THEN 'inactive_target_membership'
        WHEN v_target_membership_version = 9223372036854775807 THEN 'membership_version_exhausted'
        WHEN v_target_role_id IS NULL AND p_operation = 'revoke' THEN 'active_assignment_not_found'
        WHEN v_target_assignment_id IS NOT NULL AND v_target_role_id IS NOT NULL
             AND p_operation = 'grant' AND v_target_assignment_revoked_at IS NULL
            THEN 'assignment_already_active'
        WHEN NOT EXISTS (SELECT 1 FROM snarg_control.roles r WHERE r.role_key=p_role_key AND r.status='active') THEN 'inactive_or_unknown_role'
        WHEN v_epoch = 9223372036854775807 THEN 'authorization_epoch_exhausted'
        ELSE NULL
    END;
    v_allowed := v_reason IS NULL;
    IF v_allowed THEN v_reason := 'policy_allow'; END IF;

    INSERT INTO snarg_control.authorization_decisions (
        backend_pid, transaction_id, consumed_challenge_id, assertion_decision_id,
        trust_anchor_id, trust_anchor_record_version, tenant_id, principal_id,
        membership_id, membership_version, current_membership_version,
        actor_issuer, actor_subject, actor_type, resource_key, action_key,
        allowed, reason_code, authorization_epoch, catalogue_version,
        correlation_id, request_id
    ) VALUES (
        v_binding.backend_pid, v_binding.transaction_id, v_binding.consumed_challenge_id,
        v_binding.assertion_decision_id, v_binding.trust_anchor_id,
        v_binding.trust_anchor_record_version, v_binding.tenant_id, v_actor_id,
        v_actor_membership_id, v_binding.membership_version::bigint,
        v_actor_membership_version, v_binding.issuer, v_binding.subject_id,
        v_actor_type, v_resource, p_operation, v_allowed, v_reason, v_epoch,
        v_catalogue_version, p_correlation_id, p_request_id
    ) RETURNING decision_id, authorization_decisions.decision_uuid
      INTO v_decision_id, v_decision_uuid;

    IF v_allowed AND p_operation = 'grant' THEN
        INSERT INTO snarg_control.membership_roles (
            tenant_id, membership_id, role_id, grantor_principal_id,
            grantor_issuer, grantor_subject, grantor_type,
            grant_decision_id, grant_correlation_id
        ) VALUES (
            v_binding.tenant_id, v_target_membership_id, v_target_role_id,
            v_actor_id, v_binding.issuer, v_binding.subject_id, v_actor_type,
            v_decision_id, p_correlation_id
        ) RETURNING membership_roles.assignment_id INTO v_result_assignment_id;
    ELSIF v_allowed AND p_operation = 'revoke' THEN
        UPDATE snarg_control.membership_roles AS target_assignment
           SET revoked_at = v_now
         WHERE target_assignment.assignment_id = v_target_assignment_id
         RETURNING target_assignment.assignment_id INTO v_result_assignment_id;
    END IF;

    IF v_allowed THEN
        UPDATE snarg_control.memberships
           SET membership_version = membership_version + 1
         WHERE membership_id = v_target_membership_id;
        UPDATE snarg_control.tenant_authority_state AS authority_state
           SET authorization_epoch = authority_state.authorization_epoch + 1,
               updated_at = clock_timestamp()
         WHERE authority_state.tenant_id = v_binding.tenant_id;
        INSERT INTO snarg_control.authority_audit (
            tenant_id, backend_pid, transaction_id, consumed_challenge_id,
            assertion_decision_id, trust_anchor_id, trust_anchor_record_version,
            actor_issuer, actor_subject, actor_type, event_type, target_type,
            target_id, decision, reason_code, correlation_id, details
        ) VALUES (
            v_binding.tenant_id, v_binding.backend_pid, v_binding.transaction_id,
            v_binding.consumed_challenge_id, v_binding.assertion_decision_id,
            v_binding.trust_anchor_id, v_binding.trust_anchor_record_version,
            v_binding.issuer, v_binding.subject_id, v_actor_type,
            'membership_role.' || p_operation, 'membership_role',
            v_result_assignment_id::text, 'change', 'policy_allow', p_correlation_id,
            jsonb_build_object('decision_uuid',v_decision_uuid,
                'target_membership_id',v_target_membership_id,
                'role_key',p_role_key,'assignment_id',v_result_assignment_id,
                'authorization_epoch',v_epoch+1)
        );
    END IF;

    RETURN QUERY SELECT v_allowed, v_reason, v_result_assignment_id, v_decision_uuid,
        CASE WHEN v_allowed THEN v_epoch+1 ELSE v_epoch END;
END
$fn$;

REVOKE ALL ON FUNCTION snarg_control.manage_current_membership_role_v1(
    text, text, text, text, uuid, text
) FROM PUBLIC;
COMMENT ON FUNCTION snarg_control.manage_current_membership_role_v1(
    text, text, text, text, uuid, text
) IS 'Owner-controlled delegated membership-role grant/revocation; retains assignment episodes; no runtime EXECUTE grant.';
RESET ROLE;
