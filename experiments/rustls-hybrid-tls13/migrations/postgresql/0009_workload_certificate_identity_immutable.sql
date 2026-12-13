-- Prevent certificate trust identity and parent references from being reassigned.
-- A certificate's workload, issuer, SAN, environment, serial, fingerprint and
-- validity windows are immutable after registration. Rotation creates a new row.
BEGIN;

CREATE FUNCTION aegis_authority.prevent_workload_certificate_identity_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.certificate_id IS DISTINCT FROM OLD.certificate_id
       OR NEW.workload_id IS DISTINCT FROM OLD.workload_id
       OR NEW.issuer_id IS DISTINCT FROM OLD.issuer_id
       OR NEW.environment IS DISTINCT FROM OLD.environment
       OR NEW.dns_san IS DISTINCT FROM OLD.dns_san
       OR NEW.certificate_serial_hex IS DISTINCT FROM OLD.certificate_serial_hex
       OR NEW.certificate_fingerprint IS DISTINCT FROM OLD.certificate_fingerprint
       OR NEW.certificate_not_before IS DISTINCT FROM OLD.certificate_not_before
       OR NEW.certificate_not_after IS DISTINCT FROM OLD.certificate_not_after
       OR NEW.registration_not_before IS DISTINCT FROM OLD.registration_not_before
       OR NEW.registration_not_after IS DISTINCT FROM OLD.registration_not_after
       OR NEW.created_by IS DISTINCT FROM OLD.created_by
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'workload certificate trust identity and parent references are immutable'
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER workload_certificate_identity_immutable
    BEFORE UPDATE OF
        tenant_id, certificate_id, workload_id, issuer_id, environment, dns_san,
        certificate_serial_hex, certificate_fingerprint,
        certificate_not_before, certificate_not_after,
        registration_not_before, registration_not_after, created_by, created_at
    ON aegis_authority.workload_certificates
    FOR EACH ROW
    EXECUTE FUNCTION aegis_authority.prevent_workload_certificate_identity_mutation();

COMMIT;
