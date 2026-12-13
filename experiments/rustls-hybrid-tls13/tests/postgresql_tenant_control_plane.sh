#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0011_tenant_control_plane.sql"

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$MIGRATION"

# Seed fixtures as the migration/test owner. The runtime role is deliberately
# not a table owner and receives no BYPASSRLS capability.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE aegis_control_plane_runtime NOLOGIN;
GRANT USAGE ON SCHEMA aegis_control_plane TO aegis_control_plane_runtime;
GRANT SELECT ON aegis_control_plane.tenants TO aegis_control_plane_runtime;
GRANT SELECT, INSERT, UPDATE ON
    aegis_control_plane.memberships,
    aegis_control_plane.roles,
    aegis_control_plane.role_permissions,
    aegis_control_plane.membership_roles
TO aegis_control_plane_runtime;
GRANT SELECT, INSERT ON aegis_control_plane.audit_events TO aegis_control_plane_runtime;
GRANT SELECT ON aegis_control_plane.principals, aegis_control_plane.permissions
TO aegis_control_plane_runtime;

SELECT set_config('aegis.tenant_id', 'tenant-a', false);
INSERT INTO aegis_control_plane.tenants (tenant_id, display_name, status)
VALUES ('tenant-a', 'Tenant A', 'active');
SELECT set_config('aegis.tenant_id', 'tenant-b', false);
INSERT INTO aegis_control_plane.tenants (tenant_id, display_name, status)
VALUES ('tenant-b', 'Tenant B', 'active');
SELECT set_config('aegis.tenant_id', 'tenant-a', false);
INSERT INTO aegis_control_plane.principals (principal_id, issuer, subject)
VALUES ('principal-a', 'https://idp.example', 'subject-a'),
       ('principal-b', 'https://idp.example', 'subject-b');
INSERT INTO aegis_control_plane.memberships (tenant_id, membership_id, principal_id, status)
VALUES ('tenant-a', 'membership-a', 'principal-a', 'active');
INSERT INTO aegis_control_plane.roles (tenant_id, role_id, role_name, is_system_role)
VALUES ('tenant-a', 'role-admin-a', 'admin', true);
SELECT set_config('aegis.tenant_id', 'tenant-b', false);
INSERT INTO aegis_control_plane.memberships (tenant_id, membership_id, principal_id, status)
VALUES ('tenant-b', 'membership-b', 'principal-b', 'active');
INSERT INTO aegis_control_plane.roles (tenant_id, role_id, role_name, is_system_role)
VALUES ('tenant-b', 'role-admin-b', 'admin', true);
SELECT set_config('aegis.tenant_id', 'tenant-a', false);
INSERT INTO aegis_control_plane.permissions (permission_id, description)
VALUES ('identity.read', 'Read identity inventory');
INSERT INTO aegis_control_plane.role_permissions (tenant_id, role_id, permission_id)
VALUES ('tenant-a', 'role-admin-a', 'identity.read');
INSERT INTO aegis_control_plane.membership_roles
    (tenant_id, membership_id, role_id, assigned_by_principal_id)
VALUES ('tenant-a', 'membership-a', 'role-admin-a', 'principal-a');
INSERT INTO aegis_control_plane.audit_events
    (tenant_id, event_id, actor_principal_id, event_type, target_type, target_id, event_data)
VALUES ('tenant-a', 'event-a', 'principal-a', 'membership.created', 'membership', 'membership-a', '{"source":"test"}');
SQL

# Verify RLS isolation and fail-closed behavior using a non-owner runtime role.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET ROLE aegis_control_plane_runtime;
DO $$
DECLARE visible_count integer;
BEGIN
    SELECT count(*) INTO visible_count FROM aegis_control_plane.memberships;
    IF visible_count <> 0 THEN
        RAISE EXCEPTION 'tenant-scoped query without tenant context did not fail closed';
    END IF;
END;
$$;
SELECT set_config('aegis.tenant_id', 'tenant-a', false);
DO $$
DECLARE visible_count integer;
BEGIN
    SELECT count(*) INTO visible_count FROM aegis_control_plane.memberships;
    IF visible_count <> 1 THEN
        RAISE EXCEPTION 'tenant A should see exactly one membership, saw %', visible_count;
    END IF;
    IF EXISTS (SELECT 1 FROM aegis_control_plane.memberships WHERE tenant_id <> 'tenant-a') THEN
        RAISE EXCEPTION 'cross-tenant membership row leaked';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM aegis_control_plane.membership_roles mr
        JOIN aegis_control_plane.role_permissions rp
          ON rp.tenant_id = mr.tenant_id AND rp.role_id = mr.role_id
        WHERE mr.tenant_id = 'tenant-a' AND rp.permission_id = 'identity.read'
    ) THEN
        RAISE EXCEPTION 'expected tenant-scoped role permission assignment missing';
    END IF;
END;
$$;
RESET ROLE;

-- Composite foreign keys must reject assigning a tenant-A membership a tenant-B role.
DO $$
BEGIN
    BEGIN
        INSERT INTO aegis_control_plane.membership_roles
            (tenant_id, membership_id, role_id, assigned_by_principal_id)
        VALUES ('tenant-a', 'membership-a', 'role-admin-b', 'principal-a');
        RAISE EXCEPTION 'cross-tenant role assignment unexpectedly succeeded';
    EXCEPTION WHEN foreign_key_violation THEN
        NULL;
    END;
END;
$$;

-- Audit rows are immutable through ordinary UPDATE/DELETE paths.
SELECT set_config('aegis.tenant_id', 'tenant-a', false);
DO $$
BEGIN
    BEGIN
        UPDATE aegis_control_plane.audit_events
           SET event_type = 'tampered'
         WHERE tenant_id = 'tenant-a' AND event_id = 'event-a';
        RAISE EXCEPTION 'audit event UPDATE unexpectedly succeeded';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;
    BEGIN
        DELETE FROM aegis_control_plane.audit_events
         WHERE tenant_id = 'tenant-a' AND event_id = 'event-a';
        RAISE EXCEPTION 'audit event DELETE unexpectedly succeeded';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;
END;
$$;
SQL

echo "Tenant control-plane migration and contract checks passed."
