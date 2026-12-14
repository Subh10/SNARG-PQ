-- AEGIS-PQ experimental persistent agent authority schema.
-- PostgreSQL reference migration; not yet wired to a running service.
-- Requires PostgreSQL 14+.

BEGIN;

CREATE SCHEMA IF NOT EXISTS aegis_authority;

CREATE TABLE aegis_authority.agents (
    tenant_id text NOT NULL,
    agent_id text NOT NULL,
    display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
    purpose text NOT NULL CHECK (length(purpose) BETWEEN 1 AND 2000),
    owner_subject_id text NOT NULL,
    agent_type text NOT NULL,
    environment text NOT NULL,
    status text NOT NULL CHECK (status IN ('pending', 'active', 'suspended', 'revoked')),
    model_policy_id text NOT NULL,
    config_version bigint NOT NULL DEFAULT 1 CHECK (config_version > 0),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz,
    PRIMARY KEY (tenant_id, agent_id),
    CHECK (expires_at IS NULL OR expires_at > created_at)
);

CREATE INDEX agents_tenant_status_idx
    ON aegis_authority.agents (tenant_id, status);
CREATE INDEX agents_expiry_idx
    ON aegis_authority.agents (expires_at)
    WHERE expires_at IS NOT NULL;

CREATE TABLE aegis_authority.agent_invocation_bindings (
    tenant_id text NOT NULL,
    agent_id text NOT NULL,
    binding_id text NOT NULL,
    principal_type text NOT NULL CHECK (principal_type IN ('human', 'agent', 'service')),
    subject_id text NOT NULL,
    environment text NOT NULL,
    not_before timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, agent_id, binding_id),
    FOREIGN KEY (tenant_id, agent_id)
        REFERENCES aegis_authority.agents (tenant_id, agent_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (expires_at > not_before),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE INDEX invocation_binding_lookup_idx
    ON aegis_authority.agent_invocation_bindings
       (tenant_id, agent_id, principal_type, subject_id, environment)
    WHERE revoked_at IS NULL;

CREATE TABLE aegis_authority.tool_grants (
    tenant_id text NOT NULL,
    agent_id text NOT NULL,
    grant_id text NOT NULL,
    grant_version bigint NOT NULL CHECK (grant_version > 0),
    tool_id text NOT NULL,
    operation_id text NOT NULL,
    schema_version integer NOT NULL CHECK (schema_version > 0),
    side_effect_class text NOT NULL CHECK (side_effect_class IN ('read', 'write', 'consequential')),
    resource_scope jsonb NOT NULL,
    constraints jsonb NOT NULL DEFAULT '{}'::jsonb,
    approval_policy_id text,
    rate_limit_per_minute integer CHECK (rate_limit_per_minute IS NULL OR rate_limit_per_minute > 0),
    budget_limit_minor_units bigint CHECK (budget_limit_minor_units IS NULL OR budget_limit_minor_units >= 0),
    budget_currency char(3),
    not_before timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, agent_id, grant_id),
    FOREIGN KEY (tenant_id, agent_id)
        REFERENCES aegis_authority.agents (tenant_id, agent_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (expires_at > not_before),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at),
    CHECK ((budget_limit_minor_units IS NULL) = (budget_currency IS NULL)),
    CHECK (budget_currency IS NULL OR budget_currency ~ '^[A-Z]{3}$'),
    CHECK (jsonb_typeof(resource_scope) = 'object'),
    CHECK (jsonb_typeof(constraints) = 'object')
);

CREATE INDEX tool_grant_authorization_lookup_idx
    ON aegis_authority.tool_grants
       (tenant_id, agent_id, tool_id, operation_id, schema_version, side_effect_class)
    WHERE revoked_at IS NULL;
CREATE INDEX tool_grant_expiry_idx
    ON aegis_authority.tool_grants (expires_at)
    WHERE revoked_at IS NULL;

CREATE TABLE aegis_authority.agent_audit_events (
    event_id text PRIMARY KEY,
    tenant_id text NOT NULL,
    agent_id text,
    event_type text NOT NULL,
    actor_principal_type text NOT NULL CHECK (actor_principal_type IN ('human', 'agent', 'service', 'system')),
    actor_subject_id text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    correlation_id text NOT NULL,
    policy_version text,
    grant_id text,
    grant_version bigint,
    decision text CHECK (decision IS NULL OR decision IN ('allow', 'deny', 'not_applicable')),
    reason_code text,
    integrity_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    FOREIGN KEY (tenant_id, agent_id)
        REFERENCES aegis_authority.agents (tenant_id, agent_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (grant_version IS NULL OR grant_version > 0),
    CHECK (jsonb_typeof(integrity_metadata) = 'object')
);

CREATE INDEX agent_audit_tenant_time_idx
    ON aegis_authority.agent_audit_events (tenant_id, occurred_at DESC);
CREATE INDEX agent_audit_agent_time_idx
    ON aegis_authority.agent_audit_events (tenant_id, agent_id, occurred_at DESC);
CREATE INDEX agent_audit_correlation_idx
    ON aegis_authority.agent_audit_events (tenant_id, correlation_id);

-- Application roles must not own this table and must not receive UPDATE,
-- DELETE, or TRUNCATE privileges. This trigger is defense in depth.
CREATE FUNCTION aegis_authority.reject_audit_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'agent audit events are append-only';
END;
$$;

CREATE TRIGGER agent_audit_no_update
    BEFORE UPDATE OR DELETE ON aegis_authority.agent_audit_events
    FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_audit_mutation();

COMMIT;
