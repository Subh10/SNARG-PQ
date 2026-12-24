-- Introduced in 0.1.1: expose the compiled verifier-provider version.
-- The 0.1.0 installation script does not define this function.
CREATE FUNCTION "snarg_pq_ed25519_provider_version"() RETURNS TEXT
IMMUTABLE STRICT PARALLEL SAFE
LANGUAGE c
AS 'MODULE_PATHNAME', 'snarg_pq_ed25519_provider_version_wrapper';
