-- Adversarial contract tests for the SNARG-PQ tenant authority prototype.
-- Run after tenant_authority_schema_prototype.sql in a disposable PostgreSQL DB.
-- Tests intentionally roll back all fixture rows.

BEGIN;

INSERT INTO snarg_control.tenants (tenant_id, display_name, status) VALUES
    ('tenant-alpha', 'Tenant Alpha', 'active'),
    ('tenant-beta', 'Tenant Beta', 'active'),
    ('tenant-disabled', 'Disabled Tenant', 'disabled');

INSERT INTO snarg_control.principals (issuer, subject, principal_type, status) VALUES
    ('https://issuer.example', 'user-001', 'human', 'active'),
    ('https://issuer.example', 'user-suspended', 'human', 'suspended'),
    ('https://issuer.example', 'user-revoked', 'human', 'revoked'),
    ('https://issuer.example', 'user-expired', 'human', 'active'),
    ('https://issuer.example', 'user-future', 'human', 'active'),
    ('https://issuer.example', 'user-membership-suspended', 'human', 'active'),
    ('https://issuer.example', 'user-membership-revoked', 'human', 'active'),
    ('https://issuer.example', 'user-inactive-role', 'human', 'active');

INSERT INTO snarg_control.roles (role_key, status, catalog_version)
VALUES ('tenant.reader', 'active', 1), ('tenant.inactive', 'inactive', 1);

INSERT INTO snarg_control.permissions (resource_key, action_key, status, catalog_version)
VALUES ('security.events', 'read', 'active', 1),
       ('security.events', 'delete', 'inactive', 1);

INSERT INTO snarg_control.role_permissions (role_id, permission_id)
SELECT r.role_id, p.permission_id
FROM snarg_control.roles AS r
JOIN snarg_control.permissions AS p ON p.resource_key = 'security.events'
WHERE r.role_key IN ('tenant.reader', 'tenant.inactive')
  AND p.action_key = 'read';

INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
SELECT 'tenant-alpha', principal_id, 'active'
FROM snarg_control.principals WHERE subject = 'user-001';

INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
SELECT 'tenant-beta', principal_id, 'active'
FROM snarg_control.principals WHERE subject = 'user-001';

INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
SELECT 'tenant-alpha', principal_id, 'active'
FROM snarg_control.principals WHERE subject = 'user-suspended';

INSERT INTO snarg_control.memberships (tenant_id, principal_id, status, not_before, expires_at)
SELECT 'tenant-alpha', principal_id, 'active', clock_timestamp() - interval '1 hour',
       clock_timestamp() - interval '1 second'
FROM snarg_control.principals WHERE subject = 'user-expired';

INSERT INTO snarg_control.memberships (tenant_id, principal_id, status, not_before)
SELECT 'tenant-alpha', principal_id, 'active', clock_timestamp() + interval '1 hour'
FROM snarg_control.principals WHERE subject = 'user-future';

INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
SELECT 'tenant-alpha', principal_id, 'suspended'
FROM snarg_control.principals WHERE subject = 'user-membership-suspended';

INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
SELECT 'tenant-alpha', principal_id, 'revoked'
FROM snarg_control.principals WHERE subject = 'user-membership-revoked';

INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
SELECT 'tenant-alpha', principal_id, 'active'
FROM snarg_control.principals
WHERE subject IN ('user-revoked', 'user-inactive-role');

INSERT INTO snarg_control.membership_roles (tenant_id, membership_id, role_id, granted_by)
SELECT m.tenant_id, m.membership_id, r.role_id, 'https://issuer.example/admin'
FROM snarg_control.memberships AS m
JOIN snarg_control.principals AS p ON p.principal_id = m.principal_id
JOIN snarg_control.roles AS r
  ON r.role_key = CASE
      WHEN p.subject = 'user-inactive-role' THEN 'tenant.inactive'
      ELSE 'tenant.reader'
  END
WHERE m.tenant_id = 'tenant-alpha'
  AND p.subject IN (
      'user-001', 'user-revoked', 'user-expired', 'user-future',
      'user-membership-suspended', 'user-membership-revoked', 'user-inactive-role'
  );

DO $test$
DECLARE
    v_membership bigint;
    v_membership_beta bigint;
    v_role bigint;
    v_epoch_alpha bigint;
    v_epoch_beta bigint;
BEGIN
    IF NOT snarg_control.authorize_operation(
        'https://issuer.example', 'user-001', 'human', 'tenant-alpha', 'security.events', 'read'
    ) THEN
        RAISE EXCEPTION 'active tenant membership and role should allow exact permission';
    END IF;

    IF snarg_control.authorize_operation(
        'https://issuer.example', 'user-001', 'human', 'tenant-beta', 'security.events', 'read'
    ) THEN
        RAISE EXCEPTION 'membership without role permission must deny';
    END IF;

    IF snarg_control.authorize_operation(
        'https://issuer.example', 'user-001', 'human', 'tenant-alpha', 'security.events', 'delete'
    ) THEN
        RAISE EXCEPTION 'inactive permission must deny';
    END IF;

    IF snarg_control.authorize_operation(
        'https://issuer.example', 'user-001', 'human', 'tenant-disabled', 'security.events', 'read'
    ) THEN
        RAISE EXCEPTION 'disabled tenant must deny';
    END IF;

    IF snarg_control.authorize_operation(
        'https://issuer.example', 'user-suspended', 'human', 'tenant-alpha', 'security.events', 'read'
    ) THEN
        RAISE EXCEPTION 'suspended principal must deny';
    END IF;

    IF snarg_control.authorize_operation(
        'https://issuer.example', 'user-revoked', 'human', 'tenant-alpha', 'security.events', 'read'
    ) THEN
        RAISE EXCEPTION 'revoked principal must deny';
    END IF;

    IF snarg_control.authorize_operation(
        'https://issuer.example', 'user-expired', 'human', 'tenant-alpha', 'security.events', 'read'
    ) THEN
        RAISE EXCEPTION 'expired membership must deny';
    END IF;

    IF snarg_control.authorize_operation(
        'https://issuer.example', 'user-future', 'human', 'tenant-alpha', 'security.events', 'read'
    ) THEN
        RAISE EXCEPTION 'membership before not_before must deny';
    END IF;

    IF snarg_control.authorize_operation(
        'https://issuer.example', 'user-membership-suspended', 'human', 'tenant-alpha',
        'security.events', 'read'
    ) THEN
        RAISE EXCEPTION 'suspended membership must deny';
    END IF;

    IF snarg_control.authorize_operation(
        'https://issuer.example', 'user-membership-revoked', 'human', 'tenant-alpha',
        'security.events', 'read'
    ) THEN
        RAISE EXCEPTION 'revoked membership must deny';
    END IF;

    IF snarg_control.authorize_operation(
        'https://issuer.example', 'user-inactive-role', 'human', 'tenant-alpha',
        'security.events', 'read'
    ) THEN
        RAISE EXCEPTION 'inactive role must deny';
    END IF;

    -- An identity is issuer+subject, not email/display name; duplicate identity
    -- under the same issuer must be rejected by the unique constraint.
    BEGIN
        INSERT INTO snarg_control.principals (issuer, subject, principal_type, status)
        VALUES ('https://issuer.example', 'user-001', 'human', 'active');
        RAISE EXCEPTION 'duplicate issuer+subject unexpectedly accepted';
    EXCEPTION WHEN unique_violation THEN
        NULL;
    END;

    -- A membership role cannot be attached to a membership while claiming a
    -- different tenant, even if the role itself is valid.
    SELECT membership_id INTO v_membership
    FROM snarg_control.memberships
    WHERE tenant_id = 'tenant-alpha'
      AND principal_id = (SELECT principal_id FROM snarg_control.principals WHERE subject = 'user-001');

    SELECT role_id INTO v_role FROM snarg_control.roles WHERE role_key = 'tenant.reader';

    BEGIN
        INSERT INTO snarg_control.membership_roles (tenant_id, membership_id, role_id, granted_by)
        VALUES ('tenant-beta', v_membership, v_role, 'https://issuer.example/admin');
        RAISE EXCEPTION 'cross-tenant role assignment unexpectedly accepted';
    EXCEPTION WHEN foreign_key_violation THEN
        NULL;
    END;

    -- Moving a membership-role assignment between tenants must invalidate
    -- both tenants' authorization epochs. Otherwise the old tenant can retain
    -- stale authorization state after its assignment is removed.
    SELECT membership_id INTO v_membership_beta
    FROM snarg_control.memberships
    WHERE tenant_id = 'tenant-beta'
      AND principal_id = (SELECT principal_id FROM snarg_control.principals WHERE subject = 'user-001');
    SELECT authorization_epoch INTO v_epoch_alpha
    FROM snarg_control.tenant_authority_state WHERE tenant_id = 'tenant-alpha';
    SELECT authorization_epoch INTO v_epoch_beta
    FROM snarg_control.tenant_authority_state WHERE tenant_id = 'tenant-beta';

    UPDATE snarg_control.membership_roles
       SET tenant_id = 'tenant-beta', membership_id = v_membership_beta
     WHERE tenant_id = 'tenant-alpha'
       AND membership_id = v_membership
       AND role_id = v_role;

    IF (SELECT authorization_epoch FROM snarg_control.tenant_authority_state
        WHERE tenant_id = 'tenant-alpha') <> v_epoch_alpha + 1 THEN
        RAISE EXCEPTION 'old tenant authorization epoch was not advanced on role reassignment';
    END IF;
    IF (SELECT authorization_epoch FROM snarg_control.tenant_authority_state
        WHERE tenant_id = 'tenant-beta') <> v_epoch_beta + 1 THEN
        RAISE EXCEPTION 'new tenant authorization epoch was not advanced on role reassignment';
    END IF;

    -- The broker role must not read authority tables directly or mutate audit.
    IF has_table_privilege('snarg_broker_runtime', 'snarg_control.tenants', 'SELECT')
       OR has_table_privilege('snarg_broker_runtime', 'snarg_control.memberships', 'SELECT')
       OR has_table_privilege('snarg_broker_runtime', 'snarg_control.authority_audit', 'INSERT') THEN
        RAISE EXCEPTION 'broker runtime has direct table privilege';
    END IF;
    -- The current predicate accepts issuer, subject, and tenant as parameters.
    -- Until it derives them from a verified transaction-bound identity, the
    -- broker must not be able to invoke it (otherwise it can impersonate users).
    IF has_function_privilege(
        'snarg_broker_runtime',
        'snarg_control.authorize_operation(text,text,text,text,text,text)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'broker runtime can invoke authorization with caller-asserted identity';
    END IF;

    -- Provisioning is a distinct database trust identity, not an alias of
    -- the broker. The exact capability is catalogued but not assigned or
    -- executable yet; the future function must bind it to a verified actor.
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname = 'snarg_provisioning_runtime'
          AND NOT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb
          AND NOT rolcreaterole AND NOT rolbypassrls AND NOT rolinherit
    ) THEN
        RAISE EXCEPTION 'dedicated provisioning runtime role is missing or unsafe';
    END IF;
    IF pg_catalog.pg_has_role('snarg_broker_runtime', 'snarg_provisioning_runtime', 'MEMBER')
       OR pg_catalog.pg_has_role('snarg_provisioning_runtime', 'snarg_control_owner', 'MEMBER')
       OR pg_catalog.pg_has_role('snarg_provisioning_runtime', 'snarg_identity_verifier_owner', 'MEMBER')
       OR pg_catalog.pg_has_role('snarg_provisioning_runtime', 'snarg_membership_provisioner_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'provisioning role has an unsafe role-membership edge';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM snarg_control.permissions
        WHERE resource_key = 'tenant.memberships'
          AND action_key = 'provision' AND status = 'active'
    ) THEN
        RAISE EXCEPTION 'exact tenant membership provisioning capability is not catalogued';
    END IF;
    IF EXISTS (
        SELECT 1 FROM snarg_control.role_permissions rp
        JOIN snarg_control.permissions p USING (permission_id)
        WHERE p.resource_key = 'tenant.memberships' AND p.action_key = 'provision'
    ) THEN
        RAISE EXCEPTION 'provisioning capability must not be assigned by default';
    END IF;
    IF has_table_privilege('snarg_provisioning_runtime', 'snarg_control.memberships', 'INSERT')
       OR has_table_privilege('snarg_provisioning_runtime', 'snarg_control.authority_audit', 'INSERT') THEN
        RAISE EXCEPTION 'provisioning runtime has direct table-write privileges';
    END IF;

    -- The SECURITY DEFINER owner is isolated and has only the rights required
    -- by the atomic provisioning operation; the runtime role gets none.
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname = 'snarg_membership_provisioner_owner'
          AND NOT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb
          AND NOT rolcreaterole AND NOT rolbypassrls AND NOT rolinherit
    ) THEN
        RAISE EXCEPTION 'membership provisioner function owner is missing or unsafe';
    END IF;
    IF pg_catalog.pg_has_role('snarg_membership_provisioner_owner', 'snarg_control_owner', 'MEMBER')
       OR pg_catalog.pg_has_role('snarg_membership_provisioner_owner', 'snarg_identity_verifier_owner', 'MEMBER')
       OR pg_catalog.pg_has_role('snarg_membership_provisioner_owner', 'snarg_provisioning_runtime', 'MEMBER')
       OR pg_catalog.pg_has_role('snarg_membership_provisioner_owner', 'snarg_broker_runtime', 'MEMBER') THEN
        RAISE EXCEPTION 'membership provisioner owner has an unsafe role-membership edge';
    END IF;
    IF NOT has_table_privilege('snarg_membership_provisioner_owner', 'snarg_control.memberships', 'INSERT')
       OR NOT has_table_privilege('snarg_membership_provisioner_owner', 'snarg_control.authority_audit', 'INSERT')
       OR has_table_privilege('snarg_membership_provisioner_owner', 'snarg_control.memberships', 'UPDATE')
       OR has_table_privilege('snarg_membership_provisioner_owner', 'snarg_control.memberships', 'DELETE')
       OR has_table_privilege('snarg_membership_provisioner_owner', 'snarg_control.authority_audit', 'UPDATE')
       OR has_table_privilege('snarg_membership_provisioner_owner', 'snarg_control.authority_audit', 'DELETE') THEN
        RAISE EXCEPTION 'membership provisioner owner privileges are not narrowly scoped';
    END IF;
    IF has_function_privilege('snarg_provisioning_runtime',
          'snarg_control.authorize_operation(text,text,text,text,text,text)', 'EXECUTE') THEN
        RAISE EXCEPTION 'provisioning runtime can bypass the SECURITY DEFINER boundary';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname IN ('snarg_control_owner', 'snarg_identity_verifier_owner', 'snarg_broker_runtime', 'snarg_provisioning_runtime', 'snarg_membership_provisioner_owner')
          AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole)
    ) THEN
        RAISE EXCEPTION 'prototype role has an unsafe elevated attribute';
    END IF;
END
$test$;


-- Lifecycle and immutable-identity contracts. These checks protect the
-- authority model from silent identity reassignment or resurrection.
DO $lifecycle$
DECLARE
    v_principal_id bigint;
    v_membership_id bigint;
BEGIN
    BEGIN
        UPDATE snarg_control.tenants SET status = 'active'
        WHERE tenant_id = 'tenant-disabled';
        RAISE EXCEPTION 'disabled tenant unexpectedly reactivated';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        NULL;
    END;

    SELECT principal_id INTO v_principal_id
    FROM snarg_control.principals WHERE subject = 'user-revoked';

    BEGIN
        UPDATE snarg_control.principals SET status = 'active'
        WHERE principal_id = v_principal_id;
        RAISE EXCEPTION 'revoked principal unexpectedly reactivated';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        NULL;
    END;

    BEGIN
        UPDATE snarg_control.principals SET subject = 'user-001-reassigned'
        WHERE subject = 'user-001';
        RAISE EXCEPTION 'principal subject unexpectedly mutated';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        NULL;
    END;

    SELECT membership_id INTO v_membership_id
    FROM snarg_control.memberships
    WHERE tenant_id = 'tenant-alpha'
      AND principal_id = v_principal_id;

    BEGIN
        UPDATE snarg_control.memberships SET status = 'active'
        WHERE membership_id = (
            SELECT membership_id FROM snarg_control.memberships
            WHERE tenant_id = 'tenant-alpha'
              AND principal_id = (
                  SELECT principal_id FROM snarg_control.principals
                  WHERE subject = 'user-membership-revoked'
              )
        );
        RAISE EXCEPTION 'revoked membership unexpectedly reactivated';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        NULL;
    END;

    BEGIN
        UPDATE snarg_control.memberships SET tenant_id = 'tenant-beta'
        WHERE membership_id = (
            SELECT membership_id FROM snarg_control.memberships
            WHERE tenant_id = 'tenant-alpha'
              AND principal_id = (
                  SELECT principal_id FROM snarg_control.principals
                  WHERE subject = 'user-001'
              )
        );
        RAISE EXCEPTION 'membership tenant identity unexpectedly mutated';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        NULL;
    END;
END
$lifecycle$;


INSERT INTO snarg_control.authority_audit (
    tenant_id, actor_issuer, actor_subject, event_type, target_type,
    target_id, decision, reason_code, correlation_id
) VALUES (
    'tenant-alpha', 'https://issuer.example', 'user-001',
    'membership.checked', 'membership', 'fixture', 'allow', 'test',
    'tenant-authority-prototype'
);

DO $audit$
BEGIN
    BEGIN
        UPDATE snarg_control.authority_audit
        SET reason_code = 'tampered'
        WHERE correlation_id = 'tenant-authority-prototype';
        RAISE EXCEPTION 'audit UPDATE unexpectedly succeeded';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        NULL;
    END;

    BEGIN
        DELETE FROM snarg_control.authority_audit
        WHERE correlation_id = 'tenant-authority-prototype';
        RAISE EXCEPTION 'audit DELETE unexpectedly succeeded';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        NULL;
    END;
END
$audit$;


-- Audit insertion and outbox enqueue are one atomic database transaction.
DO $audit_outbox_contract$
DECLARE
    v_event_id bigint;
    v_rollback_event_id bigint;
    v_count integer;
BEGIN
    SELECT event_id INTO v_event_id
      FROM snarg_control.authority_audit
     WHERE correlation_id = 'tenant-authority-prototype';

    SELECT count(*) INTO v_count
      FROM snarg_control.authority_audit_outbox
     WHERE event_id = v_event_id
       AND event_payload->>'actor_subject' = 'user-001'
       AND event_payload->>'event_type' = 'membership.checked';
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'audit event was not mirrored exactly once to transactional outbox';
    END IF;

    BEGIN
        INSERT INTO snarg_control.authority_audit (
            tenant_id, actor_issuer, actor_subject, event_type, target_type,
            target_id, decision, reason_code, correlation_id
        ) VALUES (
            'tenant-alpha', 'https://issuer.example', 'user-001',
            'membership.rollback_probe', 'membership', 'rollback-probe',
            'change', 'test', 'audit-outbox-rollback-probe'
        ) RETURNING event_id INTO v_rollback_event_id;
        RAISE EXCEPTION 'force audit/outbox transaction rollback';
    EXCEPTION WHEN raise_exception THEN
        NULL;
    END;

    IF EXISTS (
        SELECT 1 FROM snarg_control.authority_audit
         WHERE correlation_id = 'audit-outbox-rollback-probe'
    ) OR EXISTS (
        SELECT 1 FROM snarg_control.authority_audit_outbox
         WHERE event_id = v_rollback_event_id
    ) THEN
        RAISE EXCEPTION 'audit or outbox row survived transaction rollback';
    END IF;

    IF has_table_privilege('snarg_broker_runtime',
          'snarg_control.authority_audit_outbox', 'SELECT')
       OR has_table_privilege('snarg_broker_runtime',
          'snarg_control.authority_audit_outbox', 'INSERT')
       OR has_table_privilege('snarg_broker_runtime',
          'snarg_control.authority_audit_outbox', 'UPDATE')
       OR has_table_privilege('snarg_broker_runtime',
          'snarg_control.authority_audit_outbox', 'DELETE')
       OR has_table_privilege('snarg_provisioning_runtime',
          'snarg_control.authority_audit_outbox', 'SELECT')
       OR has_table_privilege('snarg_provisioning_runtime',
          'snarg_control.authority_audit_outbox', 'INSERT')
       OR has_table_privilege('snarg_provisioning_runtime',
          'snarg_control.authority_audit_outbox', 'UPDATE')
       OR has_table_privilege('snarg_provisioning_runtime',
          'snarg_control.authority_audit_outbox', 'DELETE') THEN
        RAISE EXCEPTION 'application runtime role has direct audit outbox access';
    END IF;
END
$audit_outbox_contract$;


-- A revoked membership is retained as an immutable episode, while a fresh
-- episode may be created for the same tenant/principal pair. A suspended
-- episode remains live and must continue to block a second episode.
DO $membership_episode_contract$
DECLARE
    v_principal_id bigint;
    v_revoked_count integer;
    v_active_count integer;
    v_rejected boolean := false;
BEGIN
    SELECT principal_id INTO v_principal_id
      FROM snarg_control.principals
     WHERE issuer = 'https://issuer.example'
       AND subject = 'user-membership-revoked';

    INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
    VALUES ('tenant-alpha', v_principal_id, 'active');

    SELECT count(*) INTO v_revoked_count
      FROM snarg_control.memberships
     WHERE tenant_id = 'tenant-alpha'
       AND principal_id = v_principal_id
       AND status = 'revoked';
    SELECT count(*) INTO v_active_count
      FROM snarg_control.memberships
     WHERE tenant_id = 'tenant-alpha'
       AND principal_id = v_principal_id
       AND status = 'active';

    IF v_revoked_count <> 1 OR v_active_count <> 1 THEN
        RAISE EXCEPTION
            're-provisioning must preserve one revoked episode and create one active episode';
    END IF;

    SELECT principal_id INTO v_principal_id
      FROM snarg_control.principals
     WHERE issuer = 'https://issuer.example'
       AND subject = 'user-membership-suspended';

    BEGIN
        INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
        VALUES ('tenant-alpha', v_principal_id, 'active');
    EXCEPTION WHEN unique_violation THEN
        v_rejected := true;
    END;

    IF NOT v_rejected THEN
        RAISE EXCEPTION
            'a suspended membership must block a second live membership episode';
    END IF;
END
$membership_episode_contract$;

ROLLBACK;
