-- Experimental bridge from verified transaction identity to tenant authority.
-- CI/design artifact only; never apply as a production migration.
-- Must run after tenant_authority_schema_prototype.sql and
-- transaction_bound_tenant_identity_poc.sql in a disposable database.

BEGIN;

-- The definer is the verifier owner, not the broker. It can read only the
-- verifier's protected transaction binding and call the authority predicate.
GRANT USAGE ON SCHEMA snarg_identity TO snarg_identity_verifier_owner;
GRANT SELECT ON snarg_identity.bindings TO snarg_identity_verifier_owner;

-- The provisioning definer receives verified-binding read access only after
-- the identity schema has been created. Runtime identities remain unprivileged.
GRANT USAGE ON SCHEMA snarg_identity TO snarg_membership_provisioner_owner;
GRANT SELECT ON snarg_identity.bindings TO snarg_membership_provisioner_owner;

-- Row-locking active tenant/principal records requires UPDATE privilege in
-- PostgreSQL. Expose only non-authoritative timestamps to the definer role;
-- status and identity columns remain immutable to this function owner.
GRANT UPDATE (updated_at) ON snarg_control.tenants, snarg_control.principals
    TO snarg_membership_provisioner_owner;

-- PostgreSQL requires UPDATE privilege on a row-locked relation for SELECT
-- ... FOR SHARE. Grant it only on the non-authoritative timestamp columns;
-- the verifier owner cannot rewrite tenant epochs or catalogue versions.
GRANT UPDATE (updated_at) ON snarg_control.tenant_authority_state,
    snarg_control.catalogue_state TO snarg_identity_verifier_owner;

-- The provisioning definer takes the same version-row locks before making
-- an authorization decision. PostgreSQL requires UPDATE privilege for
-- SELECT ... FOR SHARE; only non-authoritative timestamp columns are exposed.
GRANT UPDATE (updated_at) ON snarg_control.tenant_authority_state,
    snarg_control.catalogue_state TO snarg_membership_provisioner_owner;

CREATE FUNCTION snarg_control.authorize_current_operation(
    p_resource_key text,
    p_action_key text
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control, snarg_identity
AS $function$
DECLARE
    v_issuer text;
    v_subject text;
    v_actor_type text;
    v_operation_scope text;
    v_membership_version numeric;
    v_tenant_id text;
    v_principal_id bigint;
    v_membership_id bigint;
    v_allowed boolean := false;
    v_authorization_epoch bigint;
    v_catalogue_version bigint;
    v_transaction_id text := pg_current_xact_id()::text;
    v_correlation_id text := pg_backend_pid()::text || ':' || pg_current_xact_id()::text;
BEGIN
    SELECT b.issuer, b.subject_id, b.actor_type, b.operation_scope,
           b.membership_version, b.tenant_id
      INTO v_issuer, v_subject, v_actor_type, v_operation_scope,
           v_membership_version, v_tenant_id
      FROM snarg_identity.bindings AS b
     WHERE b.backend_pid = pg_backend_pid()
       AND b.transaction_id = v_transaction_id;

    IF NOT FOUND THEN
        RETURN false;
    END IF;

    SELECT p.principal_id
      INTO v_principal_id
      FROM snarg_control.principals AS p
     WHERE p.issuer = v_issuer AND p.subject = v_subject;

    SELECT m.membership_id
      INTO v_membership_id
      FROM snarg_control.memberships AS m
      JOIN snarg_control.principals AS p ON p.principal_id = m.principal_id
     WHERE m.tenant_id = v_tenant_id
       AND p.issuer = v_issuer AND p.subject = v_subject;

    -- Shared locks keep both version rows stable until this transaction ends.
    -- Authority/catalogue mutations advance these rows through triggers and
    -- therefore cannot race the decision snapshot.
    SELECT s.authorization_epoch, c.catalogue_version
      INTO v_authorization_epoch, v_catalogue_version
      FROM snarg_control.tenant_authority_state AS s
      CROSS JOIN snarg_control.catalogue_state AS c
     WHERE s.tenant_id = v_tenant_id AND c.singleton
     FOR SHARE OF s, c;

    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- The signed assertion is operation-scoped and bound to the authority
    -- epoch observed by the broker. Reject scope confusion and stale grants.
    v_allowed := v_operation_scope = p_resource_key || '.' || p_action_key
        AND v_membership_version = v_authorization_epoch;
    IF v_allowed THEN
        v_allowed := snarg_control.authorize_operation(
            v_issuer, v_subject, v_actor_type, v_tenant_id,
            p_resource_key, p_action_key
        );
    END IF;

    INSERT INTO snarg_control.authorization_decisions (
        tenant_id, principal_id, membership_id, actor_type,
        resource_key, action_key, allowed, reason_code,
        authorization_epoch, catalogue_version, correlation_id, transaction_id
    ) VALUES (
        v_tenant_id, v_principal_id, v_membership_id, v_actor_type,
        p_resource_key, p_action_key, v_allowed,
        CASE WHEN v_allowed THEN 'allowed' ELSE 'not_authorized' END,
        v_authorization_epoch, v_catalogue_version,
        v_correlation_id, v_transaction_id
    );

    RETURN v_allowed;
END
$function$;

ALTER FUNCTION snarg_control.authorize_current_operation(text, text)
    OWNER TO snarg_identity_verifier_owner;
REVOKE ALL ON FUNCTION snarg_control.authorize_current_operation(text, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_control.authorize_current_operation(text, text)
    TO snarg_broker_runtime;


-- Atomic, actor-attributed membership provisioning. The externally assumed
-- runtime supplies only the target principal and an administrative reason;
-- actor and tenant are always derived from the verifier-owned transaction
-- binding (backend PID + top-level transaction ID).
CREATE FUNCTION snarg_control.provision_tenant_membership(
    p_target_issuer text,
    p_target_subject text,
    p_reason_code text
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control, snarg_identity
AS $provision$
DECLARE
    v_actor_issuer text;
    v_actor_subject text;
    v_actor_type text;
    v_tenant_id text;
    v_target_principal_id bigint;
    v_membership_id bigint;
    v_transaction_id text := pg_current_xact_id()::text;
    v_correlation_id text := pg_backend_pid()::text || ':' || pg_current_xact_id()::text;
BEGIN
    IF p_target_issuer IS NULL OR length(p_target_issuer) NOT BETWEEN 1 AND 512
       OR p_target_subject IS NULL OR length(p_target_subject) NOT BETWEEN 1 AND 512
       OR p_reason_code IS NULL OR length(p_reason_code) NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION 'invalid membership provisioning request'
            USING ERRCODE = '22023';
    END IF;

    SELECT b.issuer, b.subject_id, b.actor_type, b.tenant_id
      INTO v_actor_issuer, v_actor_subject, v_actor_type, v_tenant_id
      FROM snarg_identity.bindings AS b
     WHERE b.backend_pid = pg_backend_pid()
       AND b.transaction_id = v_transaction_id;

    IF NOT FOUND OR v_actor_type <> 'human' THEN
        RAISE EXCEPTION 'verified human administrator context required'
            USING ERRCODE = '42501';
    END IF;

    -- Acquire locks in lifecycle-trigger order: tenant row, target principal
    -- row, then authorization-version rows. Tenant/principal status updates
    -- lock their source row before their AFTER trigger advances the epoch;
    -- taking the version lock first here would create a lock-order inversion.
    PERFORM 1
      FROM snarg_control.tenants AS t
     WHERE t.tenant_id = v_tenant_id
       AND t.status = 'active'
     FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'verified tenant is not active'
            USING ERRCODE = '42501';
    END IF;

    SELECT p.principal_id
      INTO v_target_principal_id
      FROM snarg_control.principals AS p
     WHERE p.issuer = p_target_issuer
       AND p.subject = p_target_subject
       AND p.status = 'active'
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'target principal is not active or does not exist'
            USING ERRCODE = '22023';
    END IF;

    -- Hold a stable authority snapshot until this transaction ends. The
    -- triggers that advance these rows on tenant, membership, principal,
    -- role, and permission changes must wait, preventing a revoke/grant race
    -- between the authorization decision and the membership+audit commit.
    PERFORM 1
      FROM snarg_control.tenant_authority_state AS s
      CROSS JOIN snarg_control.catalogue_state AS c
     WHERE s.tenant_id = v_tenant_id AND c.singleton
     FOR SHARE OF s, c;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant authority state is unavailable'
            USING ERRCODE = '42501';
    END IF;

    -- A suspended episode is still live and must not be bypassed. A revoked
    -- episode is historical and may be followed by a new membership ID.
    IF EXISTS (
        SELECT 1
          FROM snarg_control.memberships AS m
         WHERE m.tenant_id = v_tenant_id
           AND m.principal_id = v_target_principal_id
           AND m.status IN ('active', 'suspended')
    ) THEN
        RAISE EXCEPTION 'target already has a live tenant membership episode'
            USING ERRCODE = '23505';
    END IF;

    IF NOT snarg_control.authorize_operation(
        v_actor_issuer, v_actor_subject, v_actor_type, v_tenant_id,
        'tenant.memberships', 'provision'
    ) THEN
        RAISE EXCEPTION 'actor is not authorized to provision tenant memberships'
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
    VALUES (v_tenant_id, v_target_principal_id, 'active')
    RETURNING membership_id INTO v_membership_id;

    -- This append is part of the same statement transaction. Any audit
    -- constraint, trigger, or storage failure aborts the membership insert.
    INSERT INTO snarg_control.authority_audit (
        tenant_id, actor_issuer, actor_subject, event_type, target_type,
        target_id, decision, reason_code, correlation_id, details
    ) VALUES (
        v_tenant_id, v_actor_issuer, v_actor_subject,
        'tenant.membership.provisioned', 'membership',
        v_membership_id::text, 'change', p_reason_code, v_correlation_id,
        jsonb_build_object(
            'target_issuer', p_target_issuer,
            'target_subject', p_target_subject,
            'actor_type', v_actor_type,
            'transaction_id', v_transaction_id
        )
    );

    RETURN v_membership_id;
END
$provision$;

ALTER FUNCTION snarg_control.provision_tenant_membership(text, text, text)
    OWNER TO snarg_membership_provisioner_owner;
REVOKE ALL ON FUNCTION snarg_control.provision_tenant_membership(text, text, text)
    FROM PUBLIC, snarg_broker_runtime;
GRANT USAGE ON SCHEMA snarg_control TO snarg_provisioning_runtime;
GRANT EXECUTE ON FUNCTION snarg_control.provision_tenant_membership(text, text, text)
    TO snarg_provisioning_runtime;

COMMIT;
