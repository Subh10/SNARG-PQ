-- Initial tenant-aware product control-plane registry.
-- Authentication is external: issuer/subject values must come from a verified OIDC
-- token after issuer, audience, signature, expiry and nonce validation.
-- This DDL does not implement authentication middleware or trusted tenant provisioning.
BEGIN;

CREATE SCHEMA IF NOT EXISTS aegis_control_plane;

CREATE TABLE aegis_control_plane.tenants (
    tenant_id text PRIMARY KEY,
    display_name text NOT NULL CHECK (length(btrim(display_name)) BETWEEN 1 AND 200),
    status text NOT NULL CHECK (status IN ('active', 'suspended', 'closed')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE aegis_control_plane.principals (
    principal_id text PRIMARY KEY,
    issuer text NOT NULL CHECK (length(btrim(issuer)) > 0),
    subject text NOT NULL CHECK (length(btrim(subject)) > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (issuer, subject)
);

CREATE TABLE aegis_control_plane.memberships (
    tenant_id text NOT NULL REFERENCES aegis_control_plane.tenants(tenant_id),
    membership_id text NOT NULL,
    principal_id text NOT NULL REFERENCES aegis_control_plane.principals(principal_id),
    status text NOT NULL CHECK (status IN ('invited', 'active', 'suspended', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, membership_id),
    UNIQUE (tenant_id, principal_id)
);

CREATE TABLE aegis_control_plane.roles (
    tenant_id text NOT NULL REFERENCES aegis_control_plane.tenants(tenant_id),
    role_id text NOT NULL,
    role_name text NOT NULL CHECK (length(btrim(role_name)) BETWEEN 1 AND 100),
    is_system_role boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, role_id),
    UNIQUE (tenant_id, role_name)
);

CREATE TABLE aegis_control_plane.permissions (
    permission_id text PRIMARY KEY,
    description text NOT NULL CHECK (length(btrim(description)) > 0)
);

CREATE TABLE aegis_control_plane.role_permissions (
    tenant_id text NOT NULL,
    role_id text NOT NULL,
    permission_id text NOT NULL REFERENCES aegis_control_plane.permissions(permission_id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, role_id, permission_id),
    FOREIGN KEY (tenant_id, role_id)
        REFERENCES aegis_control_plane.roles(tenant_id, role_id)
);

CREATE TABLE aegis_control_plane.membership_roles (
    tenant_id text NOT NULL,
    membership_id text NOT NULL,
    role_id text NOT NULL,
    assigned_by_principal_id text NOT NULL REFERENCES aegis_control_plane.principals(principal_id),
    assigned_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, membership_id, role_id),
    FOREIGN KEY (tenant_id, membership_id)
        REFERENCES aegis_control_plane.memberships(tenant_id, membership_id),
    FOREIGN KEY (tenant_id, role_id)
        REFERENCES aegis_control_plane.roles(tenant_id, role_id)
);

CREATE TABLE aegis_control_plane.audit_events (
    tenant_id text NOT NULL REFERENCES aegis_control_plane.tenants(tenant_id),
    event_id text NOT NULL,
    actor_principal_id text REFERENCES aegis_control_plane.principals(principal_id),
    event_type text NOT NULL CHECK (length(btrim(event_type)) BETWEEN 1 AND 120),
    target_type text NOT NULL CHECK (length(btrim(target_type)) BETWEEN 1 AND 120),
    target_id text NOT NULL,
    correlation_id text,
    event_data jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(event_data) = 'object'),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, event_id)
);

CREATE INDEX memberships_principal_idx
    ON aegis_control_plane.memberships (principal_id, status);
CREATE INDEX membership_roles_role_idx
    ON aegis_control_plane.membership_roles (tenant_id, role_id);
CREATE INDEX control_plane_audit_timeline_idx
    ON aegis_control_plane.audit_events (tenant_id, occurred_at DESC);

-- Tenant-scoped tables fail closed when aegis.tenant_id is absent.
DO $$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'tenants', 'memberships', 'roles', 'role_permissions',
        'membership_roles', 'audit_events'
    ]
    LOOP
        EXECUTE format('ALTER TABLE aegis_control_plane.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE aegis_control_plane.%I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON aegis_control_plane.%I
             USING (tenant_id = nullif(current_setting(''aegis.tenant_id'', true), ''''))
             WITH CHECK (tenant_id = nullif(current_setting(''aegis.tenant_id'', true), ''''))',
            table_name
        );
    END LOOP;
END;
$$;

CREATE FUNCTION aegis_control_plane.prevent_audit_event_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'control-plane audit events are append-only'
        USING ERRCODE = 'check_violation';
END;
$$;

CREATE TRIGGER control_plane_audit_events_append_only
    BEFORE UPDATE OR DELETE ON aegis_control_plane.audit_events
    FOR EACH ROW EXECUTE FUNCTION aegis_control_plane.prevent_audit_event_mutation();

COMMIT;
