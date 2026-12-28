-- Real tenant-scoped application resource and transaction-bound protected APIs.
-- The runtime receives no direct table privileges and no EXECUTE grant here.
SET LOCAL ROLE snarg_control_owner;

CREATE SCHEMA snarg_app AUTHORIZATION snarg_control_owner;
REVOKE ALL ON SCHEMA snarg_app FROM PUBLIC;

CREATE TABLE snarg_app.security_assets (
    asset_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id text COLLATE "C" NOT NULL
        REFERENCES snarg_control.tenants(tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    asset_type text COLLATE "C" NOT NULL
        CHECK (asset_type ~ '^[a-z][a-z0-9_.:-]{0,63}$'),
    asset_name text NOT NULL
        CHECK (octet_length(asset_name) BETWEEN 1 AND 200),
    external_identifier text COLLATE "C" NOT NULL
        CHECK (octet_length(external_identifier) BETWEEN 1 AND 512),
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(metadata) = 'object' AND octet_length(metadata::text) <= 8192),
    created_by text COLLATE "C" NOT NULL
        CHECK (octet_length(created_by) BETWEEN 1 AND 512),
    created_correlation_id uuid NOT NULL,
    authorization_decision_uuid uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, external_identifier),
    UNIQUE (tenant_id, asset_id)
);

REVOKE ALL ON ALL TABLES IN SCHEMA snarg_app FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA snarg_app FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA snarg_app FROM PUBLIC;

CREATE FUNCTION snarg_app.record_security_asset_created_audit()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, snarg_app, snarg_control, snarg_identity
AS $fn$
DECLARE
    v_binding record;
BEGIN
    SELECT binding.*
      INTO STRICT v_binding
      FROM snarg_identity.verified_tenant_assertion_bindings AS binding
     WHERE binding.backend_pid = pg_backend_pid()
       AND binding.transaction_id = pg_current_xact_id()
       AND binding.tenant_id = NEW.tenant_id;

    INSERT INTO snarg_control.authority_audit (
        tenant_id, backend_pid, transaction_id, consumed_challenge_id,
        assertion_decision_id, trust_anchor_id, trust_anchor_record_version,
        actor_issuer, actor_subject, actor_type, event_type, target_type,
        target_id, decision, reason_code, correlation_id, details
    )
    VALUES (
        v_binding.tenant_id, v_binding.backend_pid, v_binding.transaction_id,
        v_binding.consumed_challenge_id, v_binding.assertion_decision_id,
        v_binding.trust_anchor_id, v_binding.trust_anchor_record_version,
        v_binding.issuer, v_binding.subject_id,
        CASE v_binding.actor_type
            WHEN 1 THEN 'human'
            WHEN 2 THEN 'service'
            WHEN 3 THEN 'worker'
            ELSE 'unknown'
        END,
        'security.asset.created', 'security_asset', NEW.asset_id::text,
        'allow', 'asset_created', NEW.created_correlation_id,
        jsonb_build_object(
            'asset_type', NEW.asset_type,
            'external_identifier', NEW.external_identifier,
            'authorization_decision_uuid', NEW.authorization_decision_uuid
        )
    );
    RETURN NEW;
END
$fn$;

CREATE TRIGGER security_assets_created_audit
    AFTER INSERT ON snarg_app.security_assets
    FOR EACH ROW EXECUTE FUNCTION snarg_app.record_security_asset_created_audit();

CREATE FUNCTION snarg_app.create_security_asset_v1(
    p_asset_type text,
    p_asset_name text,
    p_external_identifier text,
    p_metadata jsonb,
    p_correlation_id uuid,
    p_request_id text DEFAULT NULL
)
RETURNS TABLE (
    allowed boolean,
    reason_code text,
    asset_id uuid,
    decision_uuid uuid
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_app, snarg_control, snarg_identity
AS $fn$
DECLARE
    v_binding record;
    v_decision record;
    v_asset_id uuid;
BEGIN
    IF p_asset_type IS NULL OR p_asset_type !~ '^[a-z][a-z0-9_.:-]{0,63}$'
       OR p_asset_name IS NULL OR octet_length(p_asset_name) NOT BETWEEN 1 AND 200
       OR p_external_identifier IS NULL
          OR octet_length(p_external_identifier) NOT BETWEEN 1 AND 512
       OR p_metadata IS NULL OR jsonb_typeof(p_metadata) <> 'object'
          OR octet_length(p_metadata::text) > 8192
       OR p_correlation_id IS NULL
       OR (p_request_id IS NOT NULL AND octet_length(p_request_id) NOT BETWEEN 1 AND 160) THEN
        RAISE EXCEPTION 'invalid security asset request' USING ERRCODE = '22023';
    END IF;

    SELECT binding.*
      INTO v_binding
      FROM snarg_identity.verified_tenant_assertion_bindings AS binding
     WHERE binding.backend_pid = pg_backend_pid()
       AND binding.transaction_id = pg_current_xact_id();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'verified transaction-bound identity is required'
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO STRICT v_decision
      FROM snarg_control.authorize_current_operation_v1(
          'security.assets', 'create', p_correlation_id, p_request_id
      );

    IF NOT v_decision.allowed THEN
        RETURN QUERY SELECT false, v_decision.reason_code, NULL::uuid,
                            v_decision.decision_uuid;
        RETURN;
    END IF;

    INSERT INTO snarg_app.security_assets (
        tenant_id, asset_type, asset_name, external_identifier, metadata,
        created_by, created_correlation_id, authorization_decision_uuid
    )
    VALUES (
        v_binding.tenant_id, p_asset_type, p_asset_name, p_external_identifier,
        p_metadata, v_binding.subject_id, p_correlation_id, v_decision.decision_uuid
    )
    RETURNING snarg_app.security_assets.asset_id INTO v_asset_id;

    RETURN QUERY SELECT true, v_decision.reason_code, v_asset_id,
                        v_decision.decision_uuid;
END
$fn$;

CREATE FUNCTION snarg_app.get_security_asset_v1(
    p_asset_id uuid,
    p_correlation_id uuid,
    p_request_id text DEFAULT NULL
)
RETURNS TABLE (
    allowed boolean,
    reason_code text,
    found boolean,
    asset_id uuid,
    asset_type text,
    asset_name text,
    external_identifier text,
    metadata jsonb,
    created_at timestamptz,
    decision_uuid uuid
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_app, snarg_control, snarg_identity
AS $fn$
DECLARE
    v_binding record;
    v_decision record;
BEGIN
    IF p_asset_id IS NULL OR p_correlation_id IS NULL
       OR (p_request_id IS NOT NULL AND octet_length(p_request_id) NOT BETWEEN 1 AND 160) THEN
        RAISE EXCEPTION 'invalid security asset read request' USING ERRCODE = '22023';
    END IF;

    SELECT binding.*
      INTO v_binding
      FROM snarg_identity.verified_tenant_assertion_bindings AS binding
     WHERE binding.backend_pid = pg_backend_pid()
       AND binding.transaction_id = pg_current_xact_id();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'verified transaction-bound identity is required'
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO STRICT v_decision
      FROM snarg_control.authorize_current_operation_v1(
          'security.assets', 'read', p_correlation_id, p_request_id
      );

    IF NOT v_decision.allowed THEN
        RETURN QUERY SELECT false, v_decision.reason_code, false, NULL::uuid,
                            NULL::text, NULL::text, NULL::text, NULL::jsonb,
                            NULL::timestamptz, v_decision.decision_uuid;
        RETURN;
    END IF;

    RETURN QUERY
    SELECT true, v_decision.reason_code, true, asset.asset_id, asset.asset_type,
           asset.asset_name, asset.external_identifier, asset.metadata,
           asset.created_at, v_decision.decision_uuid
      FROM snarg_app.security_assets AS asset
     WHERE asset.tenant_id = v_binding.tenant_id
       AND asset.asset_id = p_asset_id;

    IF NOT FOUND THEN
        RETURN QUERY SELECT true, 'not_found'::text, false, NULL::uuid,
                            NULL::text, NULL::text, NULL::text, NULL::jsonb,
                            NULL::timestamptz, v_decision.decision_uuid;
    END IF;
END
$fn$;

REVOKE ALL ON FUNCTION snarg_app.create_security_asset_v1(text, text, text, jsonb, uuid, text)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_app.get_security_asset_v1(uuid, uuid, text)
    FROM PUBLIC;

COMMENT ON TABLE snarg_app.security_assets IS
    'Tenant-scoped application resource; direct runtime table access is denied. Mutations must use the transaction-bound protected APIs.';
COMMENT ON FUNCTION snarg_app.create_security_asset_v1(text, text, text, jsonb, uuid, text) IS
    'Creates a real security asset only after transaction-bound Tenant Assertion verification and an allow decision; the asset write and audit/outbox events share one transaction.';
COMMENT ON FUNCTION snarg_app.get_security_asset_v1(uuid, uuid, text) IS
    'Reads a security asset only after transaction-bound Tenant Assertion verification and a tenant-scoped allow decision.';

RESET ROLE;
