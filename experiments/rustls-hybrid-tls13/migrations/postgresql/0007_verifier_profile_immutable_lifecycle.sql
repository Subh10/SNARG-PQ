-- Enforce immutable verifier trust configuration and one-way lifecycle transitions.
-- A new verifier configuration is represented by a new profile version.
-- Experimental reference schema; not a production PKI approval.
BEGIN;

CREATE FUNCTION aegis_authority.enforce_verifier_profile_immutability()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.profile_id IS DISTINCT FROM OLD.profile_id
       OR NEW.profile_version IS DISTINCT FROM OLD.profile_version
       OR NEW.issuer_id IS DISTINCT FROM OLD.issuer_id
       OR NEW.environment IS DISTINCT FROM OLD.environment
       OR NEW.trust_anchor_sha256 IS DISTINCT FROM OLD.trust_anchor_sha256
       OR NEW.not_before IS DISTINCT FROM OLD.not_before
       OR NEW.not_after IS DISTINCT FROM OLD.not_after
       OR NEW.created_by IS DISTINCT FROM OLD.created_by
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'verifier profile identity and trust configuration are immutable'
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.status IS DISTINCT FROM OLD.status THEN
        IF NOT (
            (OLD.status = 'pending' AND NEW.status IN ('active', 'disabled', 'revoked'))
            OR (OLD.status = 'active' AND NEW.status IN ('disabled', 'revoked'))
            OR (OLD.status = 'disabled' AND NEW.status = 'revoked')
        ) THEN
            RAISE EXCEPTION 'invalid verifier profile lifecycle transition: % -> %',
                OLD.status, NEW.status
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    IF NEW.row_version <> OLD.row_version + 1 THEN
        RAISE EXCEPTION 'verifier profile row_version must increase by exactly one'
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.updated_at <= OLD.updated_at THEN
        RAISE EXCEPTION 'verifier profile updated_at must advance'
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER workload_verifier_profile_immutable_config
    BEFORE UPDATE ON aegis_authority.workload_verifier_profiles
    FOR EACH ROW
    EXECUTE FUNCTION aegis_authority.enforce_verifier_profile_immutability();

COMMIT;
