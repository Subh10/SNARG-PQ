-- Experimental bridge from verified transaction identity to tenant authority.
-- CI/design artifact only; never apply as a production migration.
-- Must run after tenant_authority_schema_prototype.sql and
-- transaction_bound_tenant_identity_poc.sql in a disposable database.

BEGIN;

-- The definer is the verifier owner, not the broker. It can read only the
-- verifier's protected transaction binding and call the authority predicate.
GRANT USAGE ON SCHEMA snarg_identity TO snarg_identity_verifier_owner;
GRANT SELECT ON snarg_identity.bindings TO snarg_identity_verifier_owner;

CREATE FUNCTION snarg_control.authorize_current_operation(
    p_resource_key text,
    p_action_key text
)
RETURNS boolean
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control, snarg_identity
AS $function$
    SELECT COALESCE((
        SELECT snarg_control.authorize_operation(
            b.issuer, b.subject_id, b.actor_type, b.tenant_id,
            p_resource_key, p_action_key
        )
        FROM snarg_identity.bindings AS b
        WHERE b.backend_pid = pg_backend_pid()
          AND b.transaction_id = pg_current_xact_id()::text
    ), false);
$function$;

ALTER FUNCTION snarg_control.authorize_current_operation(text, text)
    OWNER TO snarg_identity_verifier_owner;
REVOKE ALL ON FUNCTION snarg_control.authorize_current_operation(text, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_control.authorize_current_operation(text, text)
    TO snarg_broker_runtime;

COMMIT;
