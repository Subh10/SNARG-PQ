-- Tenant-scoped SaaS connector and discovered application inventory.
-- Connector credentials are deliberately out of scope: store secret references only
-- in a deployment secret manager, never in these inventory tables.
BEGIN;

CREATE TABLE aegis_control_plane.connector_installations (
    tenant_id text NOT NULL REFERENCES aegis_control_plane.tenants(tenant_id),
    installation_id text NOT NULL,
    connector_key text NOT NULL CHECK (length(btrim(connector_key)) BETWEEN 1 AND 120),
    display_name text NOT NULL CHECK (length(btrim(display_name)) BETWEEN 1 AND 200),
    status text NOT NULL CHECK (status IN ('pending', 'active', 'degraded', 'disabled', 'revoked')),
    granted_scopes jsonb NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(granted_scopes) = 'array'),
    last_sync_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, installation_id),
    UNIQUE (tenant_id, connector_key, display_name)
);

CREATE TABLE aegis_control_plane.discovered_applications (
    tenant_id text NOT NULL,
    application_id text NOT NULL,
    installation_id text NOT NULL,
    external_id text NOT NULL CHECK (length(btrim(external_id)) BETWEEN 1 AND 512),
    display_name text NOT NULL CHECK (length(btrim(display_name)) BETWEEN 1 AND 200),
    category text,
    owner_reference text,
    source_updated_at timestamptz,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    source_metadata jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(source_metadata) = 'object'),
    PRIMARY KEY (tenant_id, application_id),
    UNIQUE (tenant_id, installation_id, external_id),
    FOREIGN KEY (tenant_id, installation_id)
        REFERENCES aegis_control_plane.connector_installations(tenant_id, installation_id)
);

CREATE INDEX discovered_applications_name_idx
    ON aegis_control_plane.discovered_applications (tenant_id, lower(display_name));
CREATE INDEX discovered_applications_installation_idx
    ON aegis_control_plane.discovered_applications (tenant_id, installation_id, observed_at DESC);

ALTER TABLE aegis_control_plane.connector_installations ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_control_plane.connector_installations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON aegis_control_plane.connector_installations
    USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

ALTER TABLE aegis_control_plane.discovered_applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_control_plane.discovered_applications FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON aegis_control_plane.discovered_applications
    USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

COMMIT;
