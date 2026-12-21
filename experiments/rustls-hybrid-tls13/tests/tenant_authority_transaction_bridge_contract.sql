-- Adversarial tests for the verified-identity authority bridge.
-- Run after both isolated schema prototypes and the bridge SQL in disposable CI.

BEGIN;

-- The function owner may read verified transaction bindings; neither runtime
-- identity may inspect them or invoke the caller-asserted authorization predicate.
DO $provisioner_privileges$
BEGIN
    IF NOT has_table_privilege(
        'snarg_membership_provisioner_owner', 'snarg_identity.bindings', 'SELECT'
    ) THEN
        RAISE EXCEPTION 'membership provisioner owner cannot read verified bindings';
    END IF;
    IF has_table_privilege('snarg_provisioning_runtime', 'snarg_identity.bindings', 'SELECT')
       OR has_table_privilege('snarg_broker_runtime', 'snarg_identity.bindings', 'SELECT') THEN
        RAISE EXCEPTION 'runtime identity can inspect protected verified bindings';
    END IF;
END
$provisioner_privileges$;

INSERT INTO snarg_control.tenants (tenant_id, display_name, status)
VALUES ('bridge-tenant-a', 'Bridge Tenant A', 'active'),
       ('bridge-tenant-b', 'Bridge Tenant B', 'active');

INSERT INTO snarg_control.principals (issuer, subject, principal_type, status)
VALUES ('https://bridge-issuer.example', 'verified-subject-1', 'human', 'active');

INSERT INTO snarg_control.roles (role_key, status, catalog_version)
VALUES ('bridge.reader', 'active', 1);

INSERT INTO snarg_control.permissions (resource_key, action_key, status, catalog_version)
VALUES ('security.events', 'read', 'active', 1),
       ('security.events', 'delete', 'active', 1);

INSERT INTO snarg_control.role_permissions (role_id, permission_id)
SELECT r.role_id, p.permission_id
FROM snarg_control.roles AS r
JOIN snarg_control.permissions AS p
  ON p.resource_key = 'security.events' AND p.action_key = 'read'
WHERE r.role_key = 'bridge.reader';

INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
SELECT 'bridge-tenant-a', principal_id, 'active'
FROM snarg_control.principals
WHERE issuer = 'https://bridge-issuer.example'
  AND subject = 'verified-subject-1';

INSERT INTO snarg_control.membership_roles (tenant_id, membership_id, role_id, granted_by)
SELECT m.tenant_id, m.membership_id, r.role_id, 'ci-authority-fixture'
FROM snarg_control.memberships AS m
JOIN snarg_control.principals AS p ON p.principal_id = m.principal_id
JOIN snarg_control.roles AS r ON r.role_key = 'bridge.reader'
WHERE m.tenant_id = 'bridge-tenant-a'
  AND p.issuer = 'https://bridge-issuer.example'
  AND p.subject = 'verified-subject-1';


-- Administrative capability is explicitly assigned to the fixture actor only.
INSERT INTO snarg_control.roles (role_key, status, catalog_version)
VALUES ('bridge.membership.admin', 'active', 1);
INSERT INTO snarg_control.role_permissions (role_id, permission_id)
SELECT r.role_id, p.permission_id
  FROM snarg_control.roles AS r
  JOIN snarg_control.permissions AS p
    ON p.resource_key = 'tenant.memberships' AND p.action_key = 'provision'
 WHERE r.role_key = 'bridge.membership.admin';
INSERT INTO snarg_control.membership_roles (tenant_id, membership_id, role_id, granted_by)
SELECT m.tenant_id, m.membership_id, r.role_id, 'ci-authority-fixture'
  FROM snarg_control.memberships AS m
  JOIN snarg_control.principals AS p USING (principal_id)
  JOIN snarg_control.roles AS r ON r.role_key = 'bridge.membership.admin'
 WHERE m.tenant_id = 'bridge-tenant-a'
   AND p.issuer = 'https://bridge-issuer.example'
   AND p.subject = 'verified-subject-1';

INSERT INTO snarg_control.principals (issuer, subject, principal_type, status)
VALUES ('https://bridge-issuer.example', 'provision-target-1', 'human', 'active'),
       ('https://bridge-issuer.example', 'provision-target-2', 'human', 'active'),
       ('https://bridge-issuer.example', 'provision-target-suspended', 'human', 'active'),
       ('https://bridge-issuer.example', 'provision-target-revoked', 'human', 'active');

DO $test$
BEGIN
    -- Without a verified binding, even an otherwise-authorized operation denies.
    IF snarg_control.authorize_current_operation('security.events', 'read') THEN
        RAISE EXCEPTION 'authorization allowed without transaction-bound identity';
    END IF;
END
$test$;

-- This fixture simulates the verifier's protected output. Production callers
-- cannot write this table; only the verifier owner can. The binding is scoped
-- to this backend and this top-level transaction.
INSERT INTO snarg_identity.bindings (
    backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
    audience, operation_scope, membership_version, decision_id
) VALUES (
    pg_backend_pid(), pg_current_xact_id()::text, 'bridge-tenant-a',
    'verified-subject-1', 'human', 'https://bridge-issuer.example',
    'snarg-pq-postgresql', 'security.events.read',
    COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = 'bridge-tenant-a'), 0),
    decode('00112233445566778899aabbccddeeff', 'hex')
);

-- Deliberately corrupt the verifier fixture's actor class to prove the bridge
-- compares it with the immutable authority principal type. Restore it before
-- the ordinary positive/negative operation assertions below.
UPDATE snarg_identity.bindings
   SET actor_type = 'service'
 WHERE backend_pid = pg_backend_pid()
   AND transaction_id = pg_current_xact_id()::text;

SET LOCAL ROLE snarg_broker_runtime;

DO $actor_mismatch$
BEGIN
    IF snarg_control.authorize_current_operation('security.events', 'read') THEN
        RAISE EXCEPTION 'actor-class mismatch must deny authorization';
    END IF;
END
$actor_mismatch$;

RESET ROLE;
UPDATE snarg_identity.bindings
   SET actor_type = 'human'
 WHERE backend_pid = pg_backend_pid()
   AND transaction_id = pg_current_xact_id()::text;

SET LOCAL ROLE snarg_broker_runtime;

DO $broker$
BEGIN
    IF NOT snarg_control.authorize_current_operation('security.events', 'read') THEN
        RAISE EXCEPTION 'verified tenant membership and permission should allow';
    END IF;

    IF snarg_control.authorize_current_operation('security.events', 'delete') THEN
        RAISE EXCEPTION 'ungranted operation must deny';
    END IF;

    IF snarg_control.authorize_current_operation('security.events', 'unknown.action') THEN
        RAISE EXCEPTION 'unknown operation must deny';
    END IF;

    IF has_function_privilege(
        current_user,
        'snarg_control.provision_tenant_membership(text,text,text)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'broker can execute membership provisioning';
    END IF;

    -- The broker receives no identity parameters and cannot call the unsafe
    -- legacy predicate directly or inspect the protected identity binding.
    IF has_function_privilege(
        current_user,
        'snarg_control.authorize_operation(text,text,text,text,text,text)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'broker can call caller-asserted identity predicate';
    END IF;

    -- Resolve relation OIDs through the system catalogs so this privilege
    -- assertion itself does not require USAGE on the protected identity schema.
    IF pg_catalog.has_table_privilege(
           current_user,
           (SELECT c.oid
              FROM pg_catalog.pg_class AS c
              JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
             WHERE n.nspname = 'snarg_identity' AND c.relname = 'bindings'),
           'SELECT'
       )
       OR pg_catalog.has_table_privilege(
           current_user,
           (SELECT c.oid
              FROM pg_catalog.pg_class AS c
              JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
             WHERE n.nspname = 'snarg_control' AND c.relname = 'memberships'),
           'SELECT'
       ) THEN
        RAISE EXCEPTION 'broker can inspect protected identity or authority data';
    END IF;

END
$broker$;

RESET ROLE;


-- Inject an audit-storage failure and prove the membership insert rolls back.
CREATE FUNCTION snarg_control.reject_test_provision_audit()
RETURNS trigger
LANGUAGE plpgsql
AS $test$
BEGIN
    RAISE EXCEPTION 'injected authority audit failure';
END
$test$;
CREATE TRIGGER test_reject_provision_audit
    BEFORE INSERT ON snarg_control.authority_audit
    FOR EACH ROW EXECUTE FUNCTION snarg_control.reject_test_provision_audit();

SET LOCAL ROLE snarg_provisioning_runtime;
DO $audit_atomicity$
DECLARE
    v_failed boolean := false;
BEGIN
    BEGIN
        PERFORM snarg_control.provision_tenant_membership(
            'https://bridge-issuer.example', 'provision-target-1', 'approved_test'
        );
    EXCEPTION WHEN OTHERS THEN
        v_failed := true;
    END;
    IF NOT v_failed THEN
        RAISE EXCEPTION 'provisioning unexpectedly succeeded when audit storage failed';
    END IF;
END
$audit_atomicity$;
RESET ROLE;

DROP TRIGGER test_reject_provision_audit ON snarg_control.authority_audit;
DROP FUNCTION snarg_control.reject_test_provision_audit();

DO $audit_rollback_check$
BEGIN
    IF EXISTS (
        SELECT 1
          FROM snarg_control.memberships AS m
          JOIN snarg_control.principals AS p USING (principal_id)
         WHERE m.tenant_id = 'bridge-tenant-a'
           AND p.issuer = 'https://bridge-issuer.example'
           AND p.subject = 'provision-target-1'
    ) THEN
        RAISE EXCEPTION 'membership survived failed atomic audit append';
    END IF;
END
$audit_rollback_check$;

-- Successful provisioning derives the actor and tenant from the verified
-- binding, creates no default roles, and writes a correlated audit event.
SET LOCAL ROLE snarg_provisioning_runtime;
DO $successful_provision$
BEGIN
    PERFORM snarg_control.provision_tenant_membership(
        'https://bridge-issuer.example', 'provision-target-1', 'approved_test'
    );
END
$successful_provision$;
RESET ROLE;

-- Inspect results as the privileged contract-test role; the provisioning
-- runtime itself deliberately has no direct authority-table read privileges.
DO $successful_provision_check$
DECLARE
    v_membership_id bigint;
BEGIN
    SELECT m.membership_id INTO v_membership_id
      FROM snarg_control.memberships AS m
      JOIN snarg_control.principals AS p USING (principal_id)
     WHERE m.tenant_id = 'bridge-tenant-a'
       AND p.issuer = 'https://bridge-issuer.example'
       AND p.subject = 'provision-target-1'
       AND m.status = 'active';

    IF v_membership_id IS NULL THEN
        RAISE EXCEPTION 'provisioned membership episode was not created';
    END IF;
    IF EXISTS (
        SELECT 1 FROM snarg_control.membership_roles
         WHERE tenant_id = 'bridge-tenant-a'
           AND membership_id = v_membership_id
    ) THEN
        RAISE EXCEPTION 'new membership received roles by default';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM snarg_control.authority_audit
         WHERE tenant_id = 'bridge-tenant-a'
           AND actor_issuer = 'https://bridge-issuer.example'
           AND actor_subject = 'verified-subject-1'
           AND event_type = 'tenant.membership.provisioned'
           AND target_type = 'membership'
           AND target_id = v_membership_id::text
           AND decision = 'change'
           AND reason_code = 'approved_test'
           AND details->>'target_subject' = 'provision-target-1'
    ) THEN
        RAISE EXCEPTION 'actor-attributed provisioning audit event missing';
    END IF;
END
$successful_provision_check$;

-- A suspended membership is a live episode and cannot be bypassed by
-- creating another active episode for the same tenant/principal.
INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
SELECT 'bridge-tenant-a', principal_id, 'suspended'
  FROM snarg_control.principals
 WHERE issuer = 'https://bridge-issuer.example'
   AND subject = 'provision-target-suspended';

SET LOCAL ROLE snarg_provisioning_runtime;
DO $suspended_episode$
DECLARE
    v_denied boolean := false;
BEGIN
    BEGIN
        PERFORM snarg_control.provision_tenant_membership(
            'https://bridge-issuer.example', 'provision-target-suspended', 'suspended_episode_test'
        );
    EXCEPTION WHEN unique_violation THEN
        v_denied := true;
    END;
    IF NOT v_denied THEN
        RAISE EXCEPTION 'suspended membership episode did not block re-provisioning';
    END IF;
END
$suspended_episode$;
RESET ROLE;

-- A revoked episode remains immutable history; a fresh episode receives a
-- distinct membership ID and a matching audit event.
INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
SELECT 'bridge-tenant-a', principal_id, 'revoked'
  FROM snarg_control.principals
 WHERE issuer = 'https://bridge-issuer.example'
   AND subject = 'provision-target-revoked';

SET LOCAL ROLE snarg_provisioning_runtime;
DO $revoked_episode$
BEGIN
    PERFORM snarg_control.provision_tenant_membership(
        'https://bridge-issuer.example', 'provision-target-revoked', 'reprovision_after_revocation'
    );
END
$revoked_episode$;
RESET ROLE;

DO $revoked_episode_check$
DECLARE
    v_revoked_count integer;
    v_active_count integer;
BEGIN
    SELECT count(*) INTO v_revoked_count
      FROM snarg_control.memberships AS m
      JOIN snarg_control.principals AS p USING (principal_id)
     WHERE m.tenant_id = 'bridge-tenant-a'
       AND p.issuer = 'https://bridge-issuer.example'
       AND p.subject = 'provision-target-revoked'
       AND m.status = 'revoked';

    SELECT count(*) INTO v_active_count
      FROM snarg_control.memberships AS m
      JOIN snarg_control.principals AS p USING (principal_id)
     WHERE m.tenant_id = 'bridge-tenant-a'
       AND p.issuer = 'https://bridge-issuer.example'
       AND p.subject = 'provision-target-revoked'
       AND m.status = 'active';

    IF v_revoked_count <> 1 OR v_active_count <> 1 THEN
        RAISE EXCEPTION 'revoked membership history was not preserved alongside one new active episode';
    END IF;
    IF (SELECT count(*) FROM snarg_control.authority_audit
         WHERE tenant_id = 'bridge-tenant-a'
           AND event_type = 'tenant.membership.provisioned'
           AND reason_code = 'reprovision_after_revocation') <> 1 THEN
        RAISE EXCEPTION 're-provisioning audit event missing or duplicated';
    END IF;
END
$revoked_episode_check$;

-- A verified human without the exact provisioning capability is denied.
DELETE FROM snarg_control.membership_roles
 WHERE tenant_id = 'bridge-tenant-a'
   AND membership_id = (
       SELECT m.membership_id
         FROM snarg_control.memberships AS m
         JOIN snarg_control.principals AS p USING (principal_id)
        WHERE m.tenant_id = 'bridge-tenant-a'
          AND p.issuer = 'https://bridge-issuer.example'
          AND p.subject = 'verified-subject-1'
   )
   AND role_id = (SELECT role_id FROM snarg_control.roles
                   WHERE role_key = 'bridge.membership.admin');

SET LOCAL ROLE snarg_provisioning_runtime;
DO $provision_denied$
DECLARE
    v_denied boolean := false;
BEGIN
    BEGIN
        PERFORM snarg_control.provision_tenant_membership(
            'https://bridge-issuer.example', 'provision-target-2', 'unauthorized_test'
        );
    EXCEPTION WHEN insufficient_privilege THEN
        v_denied := true;
    END;
    IF NOT v_denied THEN
        RAISE EXCEPTION 'actor without tenant.memberships/provision was not denied';
    END IF;
END
$provision_denied$;
RESET ROLE;

DO $provision_denied_no_row$
BEGIN
    IF EXISTS (
        SELECT 1 FROM snarg_control.memberships AS m
        JOIN snarg_control.principals AS p USING (principal_id)
        WHERE m.tenant_id = 'bridge-tenant-a'
          AND p.issuer = 'https://bridge-issuer.example'
          AND p.subject = 'provision-target-2'
    ) THEN
        RAISE EXCEPTION 'unauthorized provisioning created a membership';
    END IF;
END
$provision_denied_no_row$;


-- Verify provisioning is SECURITY DEFINER under its isolated non-login owner.
DO $provisioner_ownership$
DECLARE
    v_owner text;
    v_definer boolean;
BEGIN
    SELECT r.rolname, p.prosecdef
      INTO v_owner, v_definer
      FROM pg_catalog.pg_proc AS p
      JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
      JOIN pg_catalog.pg_roles AS r ON r.oid = p.proowner
     WHERE n.nspname = 'snarg_control'
       AND p.proname = 'provision_tenant_membership'
       AND pg_catalog.pg_get_function_identity_arguments(p.oid)
           = 'p_target_issuer text, p_target_subject text, p_reason_code text';

    IF v_owner <> 'snarg_membership_provisioner_owner' OR NOT v_definer THEN
        RAISE EXCEPTION 'provisioning function must be SECURITY DEFINER under isolated owner';
    END IF;
    IF NOT has_function_privilege(
        'snarg_provisioning_runtime',
        'snarg_control.provision_tenant_membership(text,text,text)',
        'EXECUTE'
    ) OR has_function_privilege(
        'snarg_broker_runtime',
        'snarg_control.provision_tenant_membership(text,text,text)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'provisioning function execute boundary is incorrect';
    END IF;
END
$provisioner_ownership$;

-- Verify the bridge is a definer function owned by the non-login verifier role.
DO $ownership$
DECLARE
    v_owner text;
    v_definer boolean;
BEGIN
    SELECT r.rolname, p.prosecdef
      INTO v_owner, v_definer
      FROM pg_catalog.pg_proc AS p
      JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
      JOIN pg_catalog.pg_roles AS r ON r.oid = p.proowner
     WHERE n.nspname = 'snarg_control'
       AND p.proname = 'authorize_current_operation'
       AND pg_catalog.pg_get_function_identity_arguments(p.oid) = 'p_resource_key text, p_action_key text';

    IF v_owner <> 'snarg_identity_verifier_owner' OR NOT v_definer THEN
        RAISE EXCEPTION 'bridge must be SECURITY DEFINER owned by verifier role';
    END IF;
END
$ownership$;

-- Every evaluated operation writes an immutable decision with the current
-- tenant authorization epoch and global catalogue version.
DO $decision_ledger$
DECLARE
    v_count bigint;
    v_epoch bigint;
    v_catalogue bigint;
    v_decision_id bigint;
    v_rejected boolean := false;
BEGIN
    SELECT count(*) INTO v_count
      FROM snarg_control.authorization_decisions
     WHERE tenant_id = 'bridge-tenant-a'
       AND transaction_id = pg_current_xact_id()::text
       AND correlation_id = pg_backend_pid()::text || ':' || pg_current_xact_id()::text;
    IF v_count < 3 THEN
        RAISE EXCEPTION 'expected allow and deny decisions to be persisted; found %', v_count;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM snarg_control.authorization_decisions
         WHERE tenant_id = 'bridge-tenant-a'
           AND resource_key = 'security.events'
           AND action_key = 'read'
           AND allowed
           AND reason_code = 'allowed'
    ) THEN
        RAISE EXCEPTION 'successful authorization decision was not persisted';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM snarg_control.authorization_decisions
         WHERE tenant_id = 'bridge-tenant-a'
           AND action_key = 'delete'
           AND NOT allowed
           AND reason_code = 'not_authorized'
    ) THEN
        RAISE EXCEPTION 'denied authorization decision was not persisted';
    END IF;

    SELECT authorization_epoch INTO v_epoch
      FROM snarg_control.tenant_authority_state
     WHERE tenant_id = 'bridge-tenant-a';
    UPDATE snarg_control.memberships
       SET status = 'suspended'
     WHERE tenant_id = 'bridge-tenant-a'
       AND status = 'active'
       AND principal_id = (
           SELECT principal_id FROM snarg_control.principals
            WHERE issuer = 'https://bridge-issuer.example'
              AND subject = 'verified-subject-1'
       );
    IF (SELECT authorization_epoch FROM snarg_control.tenant_authority_state
         WHERE tenant_id = 'bridge-tenant-a') <= v_epoch THEN
        RAISE EXCEPTION 'membership suspension did not advance tenant authorization epoch';
    END IF;
    UPDATE snarg_control.memberships
       SET status = 'active'
     WHERE tenant_id = 'bridge-tenant-a'
       AND status = 'suspended'
       AND principal_id = (
           SELECT principal_id FROM snarg_control.principals
            WHERE issuer = 'https://bridge-issuer.example'
              AND subject = 'verified-subject-1'
       );

    -- Revocation is terminal; suspension remains reversible.
    v_rejected := false;
    UPDATE snarg_control.memberships
       SET status = 'revoked'
     WHERE tenant_id = 'bridge-tenant-a'
       AND status = 'active'
       AND principal_id = (
           SELECT principal_id FROM snarg_control.principals
            WHERE issuer = 'https://bridge-issuer.example'
              AND subject = 'verified-subject-1'
       );
    BEGIN
        UPDATE snarg_control.memberships
           SET status = 'active'
         WHERE tenant_id = 'bridge-tenant-a'
           AND status = 'revoked'
           AND principal_id = (
               SELECT principal_id FROM snarg_control.principals
                WHERE issuer = 'https://bridge-issuer.example'
                  AND subject = 'verified-subject-1'
           );
    EXCEPTION WHEN SQLSTATE '55000' THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'revoked membership was reactivated';
    END IF;

    -- Fixture-level re-provisioning creates a new membership episode. This PoC
    -- does not implement the production actor-attributed audit coupling. The
    -- old revoked row remains immutable; the new episode starts without roles.
    INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
    SELECT 'bridge-tenant-a', principal_id, 'active'
      FROM snarg_control.principals
     WHERE issuer = 'https://bridge-issuer.example'
       AND subject = 'verified-subject-1';
    IF (SELECT count(*) FROM snarg_control.memberships AS m
         JOIN snarg_control.principals AS p USING (principal_id)
        WHERE m.tenant_id = 'bridge-tenant-a'
          AND p.issuer = 'https://bridge-issuer.example'
          AND p.subject = 'verified-subject-1'
          AND m.status = 'revoked') <> 1
       OR (SELECT count(*) FROM snarg_control.memberships AS m
            JOIN snarg_control.principals AS p USING (principal_id)
           WHERE m.tenant_id = 'bridge-tenant-a'
             AND p.issuer = 'https://bridge-issuer.example'
             AND p.subject = 'verified-subject-1'
             AND m.status = 'active') <> 1 THEN
        RAISE EXCEPTION 're-provisioning did not preserve revoked history and create one new active episode';
    END IF;

    v_rejected := false;
    UPDATE snarg_control.principals
       SET status = 'revoked'
     WHERE issuer = 'https://bridge-issuer.example'
       AND subject = 'verified-subject-1';
    BEGIN
        UPDATE snarg_control.principals
           SET status = 'active'
         WHERE issuer = 'https://bridge-issuer.example'
           AND subject = 'verified-subject-1';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'revoked principal was reactivated';
    END IF;

    v_rejected := false;
    UPDATE snarg_control.tenants SET status = 'disabled'
     WHERE tenant_id = 'bridge-tenant-a';
    BEGIN
        UPDATE snarg_control.tenants SET status = 'active'
         WHERE tenant_id = 'bridge-tenant-a';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'disabled tenant was reactivated';
    END IF;

    v_rejected := false;
    BEGIN
        UPDATE snarg_control.memberships SET principal_id = principal_id + 1
         WHERE tenant_id = 'bridge-tenant-a';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'membership principal binding was changed';
    END IF;

    SELECT catalogue_version INTO v_catalogue
      FROM snarg_control.catalogue_state WHERE singleton;
    UPDATE snarg_control.permissions
       SET status = 'inactive'
     WHERE resource_key = 'security.events' AND action_key = 'read';
    IF (SELECT catalogue_version FROM snarg_control.catalogue_state
         WHERE singleton) <= v_catalogue THEN
        RAISE EXCEPTION 'permission change did not advance catalogue version';
    END IF;
    UPDATE snarg_control.permissions
       SET status = 'active'
     WHERE resource_key = 'security.events' AND action_key = 'read';

    SELECT max(decision_id) INTO v_decision_id
      FROM snarg_control.authorization_decisions;
    BEGIN
        UPDATE snarg_control.authorization_decisions
           SET reason_code = 'tampered'
         WHERE decision_id = v_decision_id;
    EXCEPTION WHEN OTHERS THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'authorization decision ledger accepted UPDATE';
    END IF;

    v_rejected := false;
    BEGIN
        UPDATE snarg_control.principals
           SET principal_type = 'service'
         WHERE issuer = 'https://bridge-issuer.example'
           AND subject = 'verified-subject-1';
    EXCEPTION WHEN OTHERS THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'immutable principal actor class was changed';
    END IF;
END
$decision_ledger$;

ROLLBACK;

-- A committed or stale binding for the same backend must not authorize a
-- later transaction. Seed an intentionally stale fixture as the test
-- administrator, then exercise the bridge as the broker in a fresh xact.
BEGIN;

INSERT INTO snarg_identity.bindings (
    backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
    audience, operation_scope, membership_version, decision_id
) VALUES (
    pg_backend_pid(), '0', 'bridge-tenant-a', 'verified-subject-1',
    'human', 'https://bridge-issuer.example', 'snarg-pq-postgresql',
    'security.events.read',
    COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = 'bridge-tenant-a'), 0),
    decode('10112233445566778899aabbccddeeff', 'hex')
);

SET LOCAL ROLE snarg_broker_runtime;

DO $stale_binding$
BEGIN
    IF snarg_control.authorize_current_operation('security.events', 'read') THEN
        RAISE EXCEPTION 'stale binding from another transaction authorized operation';
    END IF;
END
$stale_binding$;

RESET ROLE;
ROLLBACK;

-- A valid subject bound to a tenant where it has no membership must deny.
-- This models a forged/cross-tenant identity binding at the bridge boundary.
BEGIN;

INSERT INTO snarg_identity.bindings (
    backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
    audience, operation_scope, membership_version, decision_id
) VALUES (
    pg_backend_pid(), pg_current_xact_id()::text, 'bridge-tenant-b',
    'verified-subject-1', 'human', 'https://bridge-issuer.example',
    'snarg-pq-postgresql', 'security.events.read',
    COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = 'bridge-tenant-b'), 0),
    decode('20112233445566778899aabbccddeeff', 'hex')
);

SET LOCAL ROLE snarg_broker_runtime;

DO $cross_tenant_binding$
BEGIN
    IF snarg_control.authorize_current_operation('security.events', 'read') THEN
        RAISE EXCEPTION 'subject without tenant-b membership was authorized';
    END IF;
END
$cross_tenant_binding$;

RESET ROLE;
ROLLBACK;

-- The broker runtime may request authorization but must not provision
-- memberships or forge actor-attributed authority audit events directly.
BEGIN;
SET LOCAL ROLE snarg_broker_runtime;
DO $provisioning_boundary$
DECLARE
    v_membership_denied boolean := false;
    v_audit_denied boolean := false;
BEGIN
    BEGIN
        INSERT INTO snarg_control.memberships DEFAULT VALUES;
    EXCEPTION WHEN insufficient_privilege THEN
        v_membership_denied := true;
    END;
    IF NOT v_membership_denied THEN
        RAISE EXCEPTION 'broker runtime directly inserted a membership';
    END IF;

    BEGIN
        INSERT INTO snarg_control.authority_audit DEFAULT VALUES;
    EXCEPTION WHEN insufficient_privilege THEN
        v_audit_denied := true;
    END;
    IF NOT v_audit_denied THEN
        RAISE EXCEPTION 'broker runtime directly inserted an authority audit event';
    END IF;
END
$provisioning_boundary$;
RESET ROLE;
ROLLBACK;
