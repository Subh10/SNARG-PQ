-- Tenant-scoped model-policy identities, immutable revisions, agent bindings,
-- and append-only lifecycle evidence. Apply after migration 0007.
-- This migration intentionally does not backfill legacy agents.model_policy_id.
BEGIN;

-- pgcrypto supplies a database-side SHA-256 check so direct SQL writes cannot
-- persist a digest that does not match the canonical JSONB representation.
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;

-- The CHECK constraint below deliberately resolves public.digest. An existing
-- pgcrypto installation in another schema must not silently leave that call
-- unresolved or bind it to a different function at migration time.
DO $extension_schema$
DECLARE installed_schema text;
BEGIN
    SELECT n.nspname INTO installed_schema
      FROM pg_extension e
      JOIN pg_namespace n ON n.oid = e.extnamespace
     WHERE e.extname = 'pgcrypto';
    IF installed_schema IS DISTINCT FROM 'public' THEN
        RAISE EXCEPTION
          'pgcrypto must be installed in schema public for migration 0009 (found: %)',
          coalesce(installed_schema, '<not installed>');
    END IF;
END;
$extension_schema$;

CREATE TABLE aegis_authority.agent_model_policies (
    tenant_id text NOT NULL,
    policy_id text NOT NULL,
    display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
    owner_subject_id text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'disabled', 'revoked')),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, policy_id)
);

CREATE TABLE aegis_authority.agent_model_policy_revisions (
    tenant_id text NOT NULL,
    policy_id text NOT NULL,
    policy_version bigint NOT NULL CHECK (policy_version > 0),
    schema_version integer NOT NULL CHECK (schema_version > 0),
    policy_document jsonb NOT NULL CHECK (jsonb_typeof(policy_document) = 'object'),
    policy_digest bytea NOT NULL CHECK (
        policy_digest = public.digest(convert_to(policy_document::text, 'UTF8'), 'sha256')
    ),
    status text NOT NULL CHECK (status IN ('draft', 'published', 'revoked')),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    published_by text,
    published_at timestamptz,
    revoked_by text,
    revoked_at timestamptz,
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    PRIMARY KEY (tenant_id, policy_id, policy_version),
    FOREIGN KEY (tenant_id, policy_id)
      REFERENCES aegis_authority.agent_model_policies (tenant_id, policy_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK ((status IN ('published', 'revoked')) = (published_at IS NOT NULL AND published_by IS NOT NULL)),
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL AND revoked_by IS NOT NULL))
);

CREATE TABLE aegis_authority.agent_model_policy_bindings (
    tenant_id text NOT NULL,
    agent_id text NOT NULL,
    binding_id text NOT NULL,
    policy_id text NOT NULL,
    policy_version bigint NOT NULL,
    environment text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'disabled', 'revoked')),
    not_before timestamptz NOT NULL,
    expires_at timestamptz,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    PRIMARY KEY (tenant_id, agent_id, binding_id),
    FOREIGN KEY (tenant_id, agent_id)
      REFERENCES aegis_authority.agents (tenant_id, agent_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, policy_id, policy_version)
      REFERENCES aegis_authority.agent_model_policy_revisions (tenant_id, policy_id, policy_version)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (expires_at IS NULL OR expires_at > not_before)
);

CREATE INDEX agent_model_policy_binding_lookup_idx
 ON aegis_authority.agent_model_policy_bindings
    (tenant_id, agent_id, environment, status, not_before, expires_at);

CREATE TABLE aegis_authority.agent_model_policy_audit_events (
    tenant_id text NOT NULL,
    event_id text NOT NULL,
    policy_id text NOT NULL,
    policy_version bigint,
    agent_id text,
    binding_id text,
    event_type text NOT NULL,
    actor_subject_id text NOT NULL,
    correlation_id text NOT NULL,
    reason_code text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    evidence_digest bytea CHECK (evidence_digest IS NULL OR octet_length(evidence_digest) = 32),
    PRIMARY KEY (tenant_id, event_id),
    FOREIGN KEY (tenant_id, policy_id)
      REFERENCES aegis_authority.agent_model_policies (tenant_id, policy_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, policy_id, policy_version)
      REFERENCES aegis_authority.agent_model_policy_revisions (tenant_id, policy_id, policy_version)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, agent_id, binding_id)
      REFERENCES aegis_authority.agent_model_policy_bindings (tenant_id, agent_id, binding_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE INDEX agent_model_policy_audit_time_idx
 ON aegis_authority.agent_model_policy_audit_events (tenant_id, policy_id, occurred_at DESC);

-- Policy revisions are immutable except for the explicitly constrained,
-- one-way lifecycle transition and a unit row-version increment.
CREATE FUNCTION aegis_authority.guard_model_policy_revision_update()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.tenant_id <> OLD.tenant_id
       OR NEW.policy_id <> OLD.policy_id
       OR NEW.policy_version <> OLD.policy_version
       OR NEW.schema_version <> OLD.schema_version
       OR NEW.policy_document <> OLD.policy_document
       OR NEW.policy_digest <> OLD.policy_digest
       OR NEW.created_by <> OLD.created_by
       OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'model policy revision content and identity are immutable';
    END IF;
    IF NEW.row_version <> OLD.row_version + 1 THEN
        RAISE EXCEPTION 'model policy revision row_version must advance by one';
    END IF;
    IF NOT (
        (OLD.status = 'draft' AND NEW.status IN ('draft', 'published'))
        OR (OLD.status = 'published' AND NEW.status IN ('published', 'revoked'))
        OR (OLD.status = 'revoked' AND NEW.status = 'revoked')
    ) THEN
        RAISE EXCEPTION 'invalid model policy revision lifecycle transition';
    END IF;
    IF OLD.published_at IS NOT NULL
       AND (NEW.published_at IS DISTINCT FROM OLD.published_at
         OR NEW.published_by IS DISTINCT FROM OLD.published_by) THEN
        RAISE EXCEPTION 'published model policy revision metadata is immutable';
    END IF;
    IF OLD.revoked_at IS NOT NULL
       AND (NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
         OR NEW.revoked_by IS DISTINCT FROM OLD.revoked_by) THEN
        RAISE EXCEPTION 'revocation metadata is immutable';
    END IF;
    IF NEW.status = 'published' AND OLD.status = 'draft'
       AND (NEW.published_at IS NULL OR NEW.published_by IS NULL) THEN
        RAISE EXCEPTION 'publishing requires actor and timestamp';
    END IF;
    IF NEW.status = 'revoked' AND OLD.status <> 'revoked'
       AND (NEW.revoked_at IS NULL OR NEW.revoked_by IS NULL) THEN
        RAISE EXCEPTION 'revocation requires actor and timestamp';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER model_policy_revision_update_guard
 BEFORE UPDATE ON aegis_authority.agent_model_policy_revisions
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.guard_model_policy_revision_update();

CREATE FUNCTION aegis_authority.guard_model_policy_identity_update()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.tenant_id <> OLD.tenant_id OR NEW.policy_id <> OLD.policy_id
       OR NEW.owner_subject_id <> OLD.owner_subject_id
       OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'model policy identity fields are immutable';
    END IF;
    IF NEW.row_version <> OLD.row_version + 1 THEN
        RAISE EXCEPTION 'model policy identity row_version must advance by one';
    END IF;
    IF NOT (
        (OLD.status = 'active' AND NEW.status IN ('active', 'disabled', 'revoked'))
        OR (OLD.status = 'disabled' AND NEW.status IN ('disabled', 'revoked'))
        OR (OLD.status = 'revoked' AND NEW.status = 'revoked')
    ) THEN
        RAISE EXCEPTION 'invalid model policy identity lifecycle transition';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER model_policy_identity_update_guard
 BEFORE UPDATE ON aegis_authority.agent_model_policies
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.guard_model_policy_identity_update();

CREATE FUNCTION aegis_authority.guard_agent_model_policy_binding()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE policy_status text; revision_status text;
BEGIN
    IF TG_OP = 'INSERT' THEN
        SELECT p.status, r.status INTO policy_status, revision_status
          FROM aegis_authority.agent_model_policies p
          JOIN aegis_authority.agent_model_policy_revisions r
            ON r.tenant_id = p.tenant_id AND r.policy_id = p.policy_id
         WHERE p.tenant_id = NEW.tenant_id AND p.policy_id = NEW.policy_id
           AND r.policy_version = NEW.policy_version
         FOR SHARE OF p, r;
        IF policy_status IS DISTINCT FROM 'active'
           OR revision_status IS DISTINCT FROM 'published' THEN
            RAISE EXCEPTION 'agent binding requires an active policy and published revision';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.tenant_id <> OLD.tenant_id OR NEW.agent_id <> OLD.agent_id
       OR NEW.binding_id <> OLD.binding_id OR NEW.policy_id <> OLD.policy_id
       OR NEW.policy_version <> OLD.policy_version OR NEW.environment <> OLD.environment
       OR NEW.not_before <> OLD.not_before OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
       OR NEW.created_by <> OLD.created_by OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'agent model policy binding identity is immutable; create a new binding';
    END IF;
    IF NEW.row_version <> OLD.row_version + 1 THEN
        RAISE EXCEPTION 'agent model policy binding row_version must advance by one';
    END IF;
    IF NOT (
        (OLD.status = 'active' AND NEW.status IN ('active', 'disabled', 'revoked'))
        OR (OLD.status = 'disabled' AND NEW.status IN ('disabled', 'revoked'))
        OR (OLD.status = 'revoked' AND NEW.status = 'revoked')
    ) THEN
        RAISE EXCEPTION 'invalid agent model policy binding lifecycle transition';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER agent_model_policy_binding_guard
 BEFORE INSERT OR UPDATE ON aegis_authority.agent_model_policy_bindings
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.guard_agent_model_policy_binding();

CREATE FUNCTION aegis_authority.reject_model_policy_audit_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'model policy audit events are append-only';
END;
$$;

CREATE TRIGGER model_policy_audit_no_update_delete
 BEFORE UPDATE OR DELETE ON aegis_authority.agent_model_policy_audit_events
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_model_policy_audit_mutation();

DO $rls$
DECLARE table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'agent_model_policies',
        'agent_model_policy_revisions',
        'agent_model_policy_bindings',
        'agent_model_policy_audit_events'
    ] LOOP
        EXECUTE format('ALTER TABLE aegis_authority.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE aegis_authority.%I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON aegis_authority.%I
             USING (tenant_id = nullif(current_setting(''aegis.tenant_id'', true), ''''))
             WITH CHECK (tenant_id = nullif(current_setting(''aegis.tenant_id'', true), ''''))',
            table_name
        );
    END LOOP;
END;
$rls$;

COMMIT;
