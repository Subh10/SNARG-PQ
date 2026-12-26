-- Apply as the controlled extension/bootstrap owner after CREATE EXTENSION.
-- The low-level verifier is a cryptographic primitive, not an application API.
-- Keep direct execution closed until a reviewed trusted-verifier wrapper exists.
REVOKE ALL PRIVILEGES
    ON FUNCTION public.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea)
    FROM PUBLIC;
