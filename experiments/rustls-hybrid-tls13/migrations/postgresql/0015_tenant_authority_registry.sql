-- Authoritative tenant, principal, membership and operation-permission registry.
-- Experimental control-plane schema. Authentication and assertion signing are separate gates.
BEGIN;

CREATE TABLE aegis_authority.tenants (
    tenant_id text PRIMARY KEY CHECK (length(tenant_id) BETWEEN 1 AND 200),
    tenant_slug text NOT NULL UNIQUE CHECK (tenant_slug = lower(tenant_slug) AND length(tenant_slug) BETWEEN 1 AND 100),
    display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
    status text NOT NULL CHECK (status IN ('provisioning', 'active', 'suspended', 'closed')),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE aegis_authority.principals (
    principal_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    principal_type text NOT NULL CHECK (principal_type IN ('human', 'service', 'worker')),
    auth_namespace text NOT NULL CHECK (length(auth_namespace) BETWEEN 1 AND 500),
    immutable_subject text NOT NULL CHECK (length(immutable_subject) BETWEEN 1 AND 1000),
    status text NOT NULL CHECK (status IN ('active', 'suspended', 'revoked')),
    profile_metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(profile_metadata) = 'object'),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (auth_namespace, immutable_subject),
    UNIQUE (principal_id, principal_type)
);

CREATE TABLE aegis_authority.tenant_roles (
    tenant_id text NOT NULL REFERENCES aegis_authority.tenants(tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    role_id text NOT NULL CHECK (length(role_id) BETWEEN 1 AND 100),
    role_name text NOT NULL CHECK (length(role_name) BETWEEN 1 AND 100),
    is_builtin boolean NOT NULL DEFAULT false,
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, role_id),
    UNIQUE (tenant_id, role_name)
);

CREATE TABLE aegis_authority.tenant_role_permissions (
    tenant_id text NOT NULL,
    role_id text NOT NULL,
    permission_scope text NOT NULL CHECK (
      permission_scope ~ '^[a-z][a-z0-9_-]*(\\.[a-z][a-z0-9_-]*){1,5}$'
      AND length(permission_scope) <= 200
    ),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, role_id, permission_scope),
    FOREIGN KEY (tenant_id, role_id)
      REFERENCES aegis_authority.tenant_roles(tenant_id, role_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TABLE aegis_authority.tenant_memberships (
    tenant_id text NOT NULL REFERENCES aegis_authority.tenants(tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    principal_id uuid NOT NULL REFERENCES aegis_authority.principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    role_id text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'suspended', 'revoked')),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    activated_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, principal_id),
    FOREIGN KEY (tenant_id, role_id)
      REFERENCES aegis_authority.tenant_roles(tenant_id, role_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL)),
    CHECK (activated_at IS NULL OR activated_at <= created_at OR status = 'active')
);

CREATE INDEX tenant_memberships_principal_status_idx
    ON aegis_authority.tenant_memberships(principal_id, status, tenant_id);

CREATE TABLE aegis_authority.tenant_authority_audit_events (
    event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id text REFERENCES aegis_authority.tenants(tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    actor_principal_id uuid REFERENCES aegis_authority.principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    event_type text NOT NULL CHECK (length(event_type) BETWEEN 1 AND 120),
    target_principal_id uuid REFERENCES aegis_authority.principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    decision text CHECK (decision IS NULL OR decision IN ('allow', 'deny', 'not_applicable')),
    reason_code text CHECK (reason_code IS NULL OR length(reason_code) <= 160),
    correlation_id text NOT NULL CHECK (length(correlation_id) BETWEEN 1 AND 200),
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX tenant_authority_audit_tenant_time_idx
    ON aegis_authority.tenant_authority_audit_events(tenant_id, occurred_at DESC);

CREATE FUNCTION aegis_authority.reject_tenant_authority_audit_mutation()
RETURNS trigger LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'tenant authority audit events are append-only';
END;
$$;

CREATE TRIGGER tenant_authority_audit_no_update_delete
    BEFORE UPDATE OR DELETE ON aegis_authority.tenant_authority_audit_events
    FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_tenant_authority_audit_mutation();

-- Force tenant filtering even for table owners. Platform-level tenant creation and
-- principal provisioning are intentionally separate privileged control-plane duties.
ALTER TABLE aegis_authority.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_authority_tenant_scope ON aegis_authority.tenants
 USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
 WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

ALTER TABLE aegis_authority.tenant_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.tenant_roles FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_authority_role_scope ON aegis_authority.tenant_roles
 USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
 WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

ALTER TABLE aegis_authority.tenant_role_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.tenant_role_permissions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_authority_permission_scope ON aegis_authority.tenant_role_permissions
 USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
 WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

ALTER TABLE aegis_authority.tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.tenant_memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_authority_membership_scope ON aegis_authority.tenant_memberships
 USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
 WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

ALTER TABLE aegis_authority.tenant_authority_audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.tenant_authority_audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_authority_audit_scope ON aegis_authority.tenant_authority_audit_events
 USING (tenant_id IS NULL OR tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

-- The broker's authorization query must join all three live lifecycle states and
-- the exact requested operation scope; this view is not itself a signed assertion.
CREATE VIEW aegis_authority.active_principal_permissions
WITH (security_barrier = true)
AS
SELECT m.tenant_id, p.principal_id, p.principal_type,
       p.auth_namespace, p.immutable_subject, r.role_id,
       rp.permission_scope, t.row_version AS tenant_version,
       p.row_version AS principal_version, m.row_version AS membership_version
  FROM aegis_authority.tenant_memberships m
  JOIN aegis_authority.tenants t ON t.tenant_id = m.tenant_id
  JOIN aegis_authority.principals p ON p.principal_id = m.principal_id
  JOIN aegis_authority.tenant_roles r
    ON r.tenant_id = m.tenant_id AND r.role_id = m.role_id
  JOIN aegis_authority.tenant_role_permissions rp
    ON rp.tenant_id = r.tenant_id AND rp.role_id = r.role_id
 WHERE t.status = 'active'
   AND p.status = 'active'
   AND m.status = 'active';

REVOKE ALL ON aegis_authority.tenants,
    aegis_authority.principals,
    aegis_authority.tenant_roles,
    aegis_authority.tenant_role_permissions,
    aegis_authority.tenant_memberships,
    aegis_authority.tenant_authority_audit_events
FROM PUBLIC;
REVOKE ALL ON aegis_authority.active_principal_permissions FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.reject_tenant_authority_audit_mutation() FROM PUBLIC;

COMMIT;
