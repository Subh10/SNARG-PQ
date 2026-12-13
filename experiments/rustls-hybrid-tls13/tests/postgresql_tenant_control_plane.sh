#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0011_tenant_control_plane.sql"

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$MIGRATION"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0012_saas_application_inventory.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0013_tenant_isolated_security_event_store.sql"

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
GRANT SELECT, INSERT ON aegis_control_plane.connector_installations,
    aegis_control_plane.discovered_applications,
    aegis_control_plane.security_events,
    aegis_control_plane.security_evidence
TO aegis_control_plane_runtime;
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


psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
-- Security event/evidence persistence is tenant-scoped and append-only.
SELECT set_config('aegis.tenant_id', 'tenant-a', false);
INSERT INTO aegis_control_plane.connector_installations
    (tenant_id, installation_id, connector_key, display_name, status)
VALUES ('tenant-a', 'install-a', 'test-connector', 'Test Connector', 'active');
INSERT INTO aegis_control_plane.security_events
    (tenant_id, event_id, schema_version, source, source_event_id, event_type,
     severity, observed_at, source_version, attributes)
VALUES ('tenant-a', 'security-event-a', 1, 'test-edr', 'source-event-a',
        'process.execution', 'high', clock_timestamp(), 'test-1', '{"process":"demo"}');
INSERT INTO aegis_control_plane.security_evidence
    (tenant_id, evidence_id, schema_version, event_id, source, source_record_id,
     sha256, media_type, captured_at, collector_version)
VALUES ('tenant-a', 'evidence-a', 1, 'security-event-a', 'test-edr',
        'record-a', repeat('a', 64), 'application/json', clock_timestamp(), 'test-1');

SET ROLE aegis_control_plane_runtime;
DO $$
DECLARE event_count integer;
DECLARE evidence_count integer;
BEGIN
    SELECT count(*) INTO event_count FROM aegis_control_plane.security_events;
    SELECT count(*) INTO evidence_count FROM aegis_control_plane.security_evidence;
    IF event_count <> 1 OR evidence_count <> 1 THEN
        RAISE EXCEPTION 'tenant A expected one event/evidence row; got %/%', event_count, evidence_count;
    END IF;
END;
$$;
RESET ROLE;

-- RLS must reject a write that names a different tenant than the session.
SET ROLE aegis_control_plane_runtime;
DO $$
BEGIN
    BEGIN
        INSERT INTO aegis_control_plane.security_events
            (tenant_id, event_id, schema_version, source, source_event_id,
             event_type, severity, observed_at, source_version, attributes)
        VALUES ('tenant-b', 'forbidden-event', 1, 'test-edr', 'forbidden-source',
                'process.execution', 'low', clock_timestamp(), 'test-1', '{}');
        RAISE EXCEPTION 'cross-tenant event insert unexpectedly succeeded';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;
END;
$$;
RESET ROLE;

-- Composite foreign key rejects evidence without an event in the same tenant.
SET ROLE aegis_control_plane_runtime;
DO $$
BEGIN
    BEGIN
        INSERT INTO aegis_control_plane.security_evidence
            (tenant_id, evidence_id, schema_version, event_id, source, source_record_id,
             sha256, media_type, captured_at, collector_version)
        VALUES ('tenant-a', 'bad-evidence', 1, 'missing-event', 'test-edr',
                'record-b', repeat('b', 64), 'application/json', clock_timestamp(), 'test-1');
        RAISE EXCEPTION 'evidence with a missing same-tenant event unexpectedly succeeded';
    EXCEPTION WHEN foreign_key_violation THEN
        NULL;
    END;
END;
$$;
RESET ROLE;

-- Ordinary UPDATE and DELETE are blocked by append-only triggers.
DO $$
BEGIN
    BEGIN
        UPDATE aegis_control_plane.security_events
           SET severity = 'critical'
         WHERE tenant_id = 'tenant-a' AND event_id = 'security-event-a';
        RAISE EXCEPTION 'security event UPDATE unexpectedly succeeded';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        NULL;
    END;
    BEGIN
        DELETE FROM aegis_control_plane.security_evidence
         WHERE tenant_id = 'tenant-a' AND evidence_id = 'evidence-a';
        RAISE EXCEPTION 'security evidence DELETE unexpectedly succeeded';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        NULL;
    END;
END;
$$;
SQL

echo "Tenant control-plane and security event/evidence migration contract checks passed."
