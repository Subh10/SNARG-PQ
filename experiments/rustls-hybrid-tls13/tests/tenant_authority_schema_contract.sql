-- Contract checks for migration 0015. Run as a disposable database administrator.
\set ON_ERROR_STOP on

DO $$
DECLARE
  tenant_a uuid := 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  tenant_b uuid := 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  principal_a uuid := '11111111-1111-4111-8111-111111111111';
  membership_a uuid := '22222222-2222-4222-8222-222222222222';
  role_a uuid := '33333333-3333-4333-8333-333333333333';
  role_b uuid := '44444444-4444-4444-8444-444444444444';
  permission_a uuid := '55555555-5555-4555-8555-555555555555';
  before_epoch bigint;
  after_epoch bigint;
  rejected boolean;
BEGIN
  INSERT INTO aegis_authority.authority_tenants
    (tenant_id, tenant_key, display_name, status)
  VALUES
    (tenant_a, 'contract-tenant-a', 'Contract Tenant A', 'active'),
    (tenant_b, 'contract-tenant-b', 'Contract Tenant B', 'active');

  INSERT INTO aegis_authority.authority_principals
    (principal_id, identity_kind, issuer, subject, status)
  VALUES (principal_a, 'oidc_human', 'https://id.example/realms/test', 'subject-001', 'active');

  INSERT INTO aegis_authority.authority_memberships
    (membership_id, tenant_id, principal_id, status)
  VALUES (membership_a, tenant_a, principal_a, 'active');

  SELECT membership_version INTO after_epoch
    FROM aegis_authority.authority_tenants WHERE tenant_id = tenant_a;
  IF after_epoch <> 2 THEN
    RAISE EXCEPTION 'membership insert did not advance tenant epoch: %', after_epoch;
  END IF;

  INSERT INTO aegis_authority.authority_roles
    (role_id, tenant_id, role_key, display_name, status)
  VALUES
    (role_a, tenant_a, 'security_analyst', 'Security Analyst', 'active'),
    (role_b, tenant_b, 'security_analyst', 'Security Analyst', 'active');

  INSERT INTO aegis_authority.authority_permissions
    (permission_id, operation_scope, description, status)
  VALUES (permission_a, 'telemetry.events.read', 'Read security telemetry', 'active');

  INSERT INTO aegis_authority.authority_role_permissions
    (tenant_id, role_id, permission_id)
  VALUES (tenant_a, role_a, permission_a);

  INSERT INTO aegis_authority.authority_membership_roles
    (tenant_id, membership_id, role_id)
  VALUES (tenant_a, membership_a, role_a);

  SELECT membership_version INTO before_epoch
    FROM aegis_authority.authority_tenants WHERE tenant_id = tenant_a;
  UPDATE aegis_authority.authority_memberships
     SET status = 'revoked', revocation_reason = 'contract test'
   WHERE membership_id = membership_a;
  SELECT membership_version INTO after_epoch
    FROM aegis_authority.authority_tenants WHERE tenant_id = tenant_a;
  IF after_epoch <= before_epoch THEN
    RAISE EXCEPTION 'membership revocation did not invalidate tenant epoch';
  END IF;

  rejected := false;
  BEGIN
    UPDATE aegis_authority.authority_memberships
       SET status = 'active' WHERE membership_id = membership_a;
  EXCEPTION WHEN OTHERS THEN
    rejected := true;
  END;
  IF NOT rejected THEN RAISE EXCEPTION 'revoked membership was reactivated'; END IF;

  rejected := false;
  BEGIN
    DELETE FROM aegis_authority.authority_memberships
     WHERE membership_id = membership_a;
  EXCEPTION WHEN OTHERS THEN
    rejected := true;
  END;
  IF NOT rejected THEN RAISE EXCEPTION 'authority membership deletion was accepted'; END IF;

  rejected := false;
  BEGIN
    UPDATE aegis_authority.authority_principals
       SET subject = 'attacker-controlled-subject'
     WHERE principal_id = principal_a;
  EXCEPTION WHEN OTHERS THEN
    rejected := true;
  END;
  IF NOT rejected THEN RAISE EXCEPTION 'immutable OIDC principal key was changed'; END IF;

  rejected := false;
  BEGIN
    UPDATE aegis_authority.authority_memberships
       SET tenant_id = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
     WHERE membership_id = membership_a;
  EXCEPTION WHEN OTHERS THEN
    rejected := true;
  END;
  IF NOT rejected THEN RAISE EXCEPTION 'membership tenant binding was changed'; END IF;

  rejected := false;
  BEGIN
    INSERT INTO aegis_authority.authority_membership_roles
      (tenant_id, membership_id, role_id)
    VALUES (tenant_a, membership_a, role_b);
  EXCEPTION WHEN foreign_key_violation THEN
    rejected := true;
  END;
  IF NOT rejected THEN RAISE EXCEPTION 'cross-tenant role assignment was accepted'; END IF;

  INSERT INTO aegis_authority.authority_audit_events
    (event_id, tenant_id, actor_kind, event_type, target_type,
     target_id, outcome, reason_code)
  VALUES
    ('66666666-6666-4666-8666-666666666666', tenant_a,
     'system_provisioner', 'membership_revoked', 'membership',
     membership_a, 'success', 'contract_test');

  rejected := false;
  BEGIN
    UPDATE aegis_authority.authority_audit_events
       SET reason_code = 'tampered'
     WHERE event_id = '66666666-6666-4666-8666-666666666666';
  EXCEPTION WHEN OTHERS THEN
    rejected := true;
  END;
  IF NOT rejected THEN RAISE EXCEPTION 'audit event UPDATE was accepted'; END IF;

  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
     WHERE rolname = 'snarg_authority_owner'
       AND (rolcanlogin OR rolsuper OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION 'authority owner role has unsafe attributes';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_class c
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))
    ) acl
    WHERE c.oid = 'aegis_authority.authority_memberships'::regclass
      AND acl.grantee = 0
      AND acl.privilege_type IN ('SELECT','INSERT','UPDATE','DELETE','TRUNCATE')
  ) THEN
    RAISE EXCEPTION 'PUBLIC unexpectedly has authority table privileges';
  END IF;
END;
$$;

-- Closed tenant and disabled principal are terminal.
DO $$
DECLARE
  rejected boolean := false;
BEGIN
  UPDATE aegis_authority.authority_tenants
     SET status = 'closed' WHERE tenant_key = 'contract-tenant-b';
  BEGIN
    UPDATE aegis_authority.authority_tenants
       SET status = 'active' WHERE tenant_key = 'contract-tenant-b';
  EXCEPTION WHEN OTHERS THEN rejected := true;
  END;
  IF NOT rejected THEN RAISE EXCEPTION 'closed tenant was reactivated'; END IF;
END;
$$;


-- Principal suspension/disablement and permission revocation must invalidate
-- tenant authorization epochs; disabled principals and audit rows are terminal.
DO $$
DECLARE
  tenant_a uuid := 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  principal_a uuid := '11111111-1111-4111-8111-111111111111';
  permission_a uuid := '55555555-5555-4555-8555-555555555555';
  before_epoch bigint;
  after_epoch bigint;
  rejected boolean := false;
BEGIN
  SELECT membership_version INTO before_epoch
    FROM aegis_authority.authority_tenants WHERE tenant_id = tenant_a;
  UPDATE aegis_authority.authority_principals
     SET status = 'suspended' WHERE principal_id = principal_a;
  SELECT membership_version INTO after_epoch
    FROM aegis_authority.authority_tenants WHERE tenant_id = tenant_a;
  IF after_epoch <= before_epoch THEN
    RAISE EXCEPTION 'principal suspension did not invalidate tenant epoch';
  END IF;

  UPDATE aegis_authority.authority_principals
     SET status = 'disabled' WHERE principal_id = principal_a;
  BEGIN
    UPDATE aegis_authority.authority_principals
       SET status = 'active' WHERE principal_id = principal_a;
  EXCEPTION WHEN OTHERS THEN rejected := true;
  END;
  IF NOT rejected THEN RAISE EXCEPTION 'disabled principal was reactivated'; END IF;

  SELECT membership_version INTO before_epoch
    FROM aegis_authority.authority_tenants WHERE tenant_id = tenant_a;
  UPDATE aegis_authority.authority_permissions
     SET status = 'retired' WHERE permission_id = permission_a;
  SELECT membership_version INTO after_epoch
    FROM aegis_authority.authority_tenants WHERE tenant_id = tenant_a;
  IF after_epoch <= before_epoch THEN
    RAISE EXCEPTION 'permission retirement did not invalidate tenant epoch';
  END IF;

  rejected := false;
  BEGIN
    DELETE FROM aegis_authority.authority_audit_events
     WHERE event_id = '66666666-6666-4666-8666-666666666666';
  EXCEPTION WHEN OTHERS THEN rejected := true;
  END;
  IF NOT rejected THEN RAISE EXCEPTION 'audit event DELETE was accepted'; END IF;
END;
$$;

SELECT 'tenant authority schema contract checks passed' AS result;
