-- Adversarial contract for immutable, two-person role-grant episodes.
-- Requires the isolated tenant authority schema and role grant lifecycle prototype.
BEGIN;


-- F-03 regression: caller-asserted identity authorization must not be
-- executable by PUBLIC or any runtime role, including inherited privileges.
DO $caller_asserted_identity_acl$
DECLARE
    v_role text;
BEGIN
    IF has_function_privilege(
        'public',
        'snarg_control.authorize_operation(text,text,text,text,text,text)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'PUBLIC can execute caller-asserted identity authorization';
    END IF;

    FOREACH v_role IN ARRAY ARRAY[
        'snarg_broker_runtime',
        'snarg_provisioning_runtime',
        'snarg_runtime_a',
        'snarg_runtime_b'
    ] LOOP
        IF has_function_privilege(
            v_role,
            'snarg_control.authorize_operation(text,text,text,text,text,text)',
            'EXECUTE'
        ) THEN
            RAISE EXCEPTION 'runtime role % can execute caller-asserted identity authorization', v_role;
        END IF;
    END LOOP;

    IF (SELECT rolcanlogin OR rolsuper OR rolbypassrls
          FROM pg_catalog.pg_roles
         WHERE rolname = 'snarg_membership_provisioner_owner') THEN
        RAISE EXCEPTION 'internal membership provisioner is not a constrained NOLOGIN role';
    END IF;
    FOREACH v_role IN ARRAY ARRAY[
        'snarg_broker_runtime',
        'snarg_provisioning_runtime',
        'snarg_runtime_a',
        'snarg_runtime_b'
    ] LOOP
        IF pg_has_role(v_role, 'snarg_membership_provisioner_owner', 'MEMBER')
           OR pg_has_role(v_role, 'snarg_role_grant_mutator_owner', 'MEMBER')
           OR pg_has_role(v_role, 'snarg_identity_verifier_owner', 'MEMBER')
           OR pg_has_role(v_role, 'snarg_control_owner', 'MEMBER') THEN
            RAISE EXCEPTION 'runtime role % inherits an internal authority owner', v_role;
        END IF;
    END LOOP;
END
$caller_asserted_identity_acl$;

-- Application runtimes cannot read or mutate grant/approval history directly.
-- The verifier owner may append approvals only; it cannot mint or revoke grants.
DO $runtime_acl$
DECLARE
    v_role text;
    v_table text;
    v_privilege text;
BEGIN
    FOREACH v_role IN ARRAY ARRAY[
        'snarg_broker_runtime',
        'snarg_provisioning_runtime',
        'snarg_runtime_a',
        'snarg_runtime_b'
    ] LOOP
        FOREACH v_table IN ARRAY ARRAY[
            'snarg_control.role_grant_requests',
            'snarg_control.role_grant_approvals',
            'snarg_control.role_grant_episodes',
            'snarg_control.role_grant_revocations',
            'snarg_control.tenant_role_delegations',
            'snarg_control.tenant_role_delegation_revocations'
        ] LOOP
            FOREACH v_privilege IN ARRAY ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE'] LOOP
                IF has_table_privilege(v_role, v_table, v_privilege) THEN
                    RAISE EXCEPTION 'runtime role % has % on %',
                        v_role, v_privilege, v_table;
                END IF;
            END LOOP;
        END LOOP;
    END LOOP;

    IF NOT has_table_privilege(
        'snarg_identity_verifier_owner',
        'snarg_control.role_grant_approvals',
        'INSERT'
    ) THEN
        RAISE EXCEPTION 'verified approval definer lost its narrow INSERT grant';
    END IF;
    IF has_table_privilege(
        'snarg_identity_verifier_owner',
        'snarg_control.role_grant_episodes',
        'INSERT'
    ) OR has_table_privilege(
        'snarg_identity_verifier_owner',
        'snarg_control.role_grant_revocations',
        'INSERT'
    ) THEN
        RAISE EXCEPTION 'approval verifier can directly mint or revoke role grants';
    END IF;
END
$runtime_acl$;


INSERT INTO snarg_control.tenants (tenant_id, display_name, status)
VALUES ('grant-contract-tenant', 'Grant Contract Tenant', 'active');
INSERT INTO snarg_control.principals (issuer, subject, principal_type, status)
VALUES ('https://grant-contract.example', 'requester', 'human', 'active'),
       ('https://grant-contract.example', 'approver-one', 'human', 'active'),
       ('https://grant-contract.example', 'approver-two', 'human', 'active'),
       ('https://grant-contract.example', 'target', 'human', 'active');
INSERT INTO snarg_control.roles (role_key, status, catalog_version)
VALUES ('grant-contract.reader', 'active', 1),
       ('grant-contract.approver', 'active', 1),
       ('grant-contract.admin', 'active', 1),
       ('grant-contract.standard', 'active', 1);
INSERT INTO snarg_control.permissions (resource_key, action_key, status, catalog_version)
VALUES ('tenant.role_grants', 'approve', 'active', 1),
       ('tenant.role_grants', 'activate', 'active', 1),
       ('tenant.role_grants', 'revoke', 'active', 1),
       ('tenant.role_grants', 'delegate', 'active', 1),
       ('security.events', 'read', 'active', 1),
       ('security.future', 'read', 'active', 1),
       ('security.expired', 'read', 'active', 1);
INSERT INTO snarg_control.role_permissions (role_id, permission_id)
SELECT r.role_id, p.permission_id
  FROM snarg_control.roles AS r
  CROSS JOIN snarg_control.permissions AS p
 WHERE (r.role_key = 'grant-contract.approver'
        AND p.resource_key = 'tenant.role_grants' AND p.action_key IN ('approve', 'activate', 'revoke', 'delegate'))
    OR (r.role_key = 'grant-contract.reader'
        AND p.resource_key IN ('security.events', 'security.future', 'security.expired')
        AND p.action_key = 'read');

INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
SELECT 'grant-contract-tenant', principal_id, 'active'
  FROM snarg_control.principals
 WHERE issuer = 'https://grant-contract.example' AND subject = 'target';

INSERT INTO snarg_control.memberships (tenant_id, principal_id, status)
SELECT 'grant-contract-tenant', principal_id, 'active'
  FROM snarg_control.principals
 WHERE issuer = 'https://grant-contract.example'
   AND subject IN ('requester', 'approver-one', 'approver-two');

-- The API deliberately permits only explicitly classified standard roles.
INSERT INTO snarg_control.role_classifications
    (role_id, classification, policy_version, classified_by_principal_id)
SELECT role_id, 'standard', 1,
       (SELECT principal_id FROM snarg_control.principals
         WHERE issuer = 'https://grant-contract.example' AND subject = 'requester')
  FROM snarg_control.roles WHERE role_key IN ('grant-contract.standard', 'grant-contract.approver');

-- Only the two delegated approvers receive the approval capability.
INSERT INTO snarg_control.membership_roles (tenant_id, membership_id, role_id, granted_by)
SELECT m.tenant_id, m.membership_id, r.role_id, 'grant-contract-fixture'
  FROM snarg_control.memberships AS m
  JOIN snarg_control.principals AS p ON p.principal_id = m.principal_id
  JOIN snarg_control.roles AS r ON r.role_key = 'grant-contract.approver'
 WHERE m.tenant_id = 'grant-contract-tenant'
   AND p.issuer = 'https://grant-contract.example'
   AND p.subject IN ('approver-one', 'approver-two');

-- Bootstrap the two approvers with fixture-only, pre-approved effective
-- grant episodes. This avoids a circular dependency in the test fixture:
-- the approval API itself must already be authorized by effective grants.
INSERT INTO snarg_control.role_grant_requests
    (tenant_id, membership_id, role_id, requester_principal_id,
     request_digest, not_before, expires_at, reason_code)
SELECT m.tenant_id, m.membership_id, r.role_id, requester.principal_id,
       CASE p.subject
         WHEN 'approver-one' THEN decode(repeat('31', 32), 'hex')
         ELSE decode(repeat('32', 32), 'hex')
       END,
       clock_timestamp() - interval '1 minute',
       clock_timestamp() + interval '1 day',
       'bootstrap_fixture'
  FROM snarg_control.memberships AS m
  JOIN snarg_control.principals AS p ON p.principal_id = m.principal_id
  JOIN snarg_control.roles AS r ON r.role_key = 'grant-contract.approver'
  JOIN snarg_control.principals AS requester
    ON requester.issuer = 'https://grant-contract.example'
   AND requester.subject = 'requester'
 WHERE m.tenant_id = 'grant-contract-tenant'
   AND p.issuer = 'https://grant-contract.example'
   AND p.subject IN ('approver-one', 'approver-two');

INSERT INTO snarg_control.role_grant_approvals
    (request_id, request_digest, approver_principal_id, approval_expires_at)
SELECT q.request_id, q.request_digest, approver.principal_id,
       clock_timestamp() + interval '30 minutes'
  FROM snarg_control.role_grant_requests AS q
  CROSS JOIN snarg_control.principals AS approver
 WHERE q.reason_code = 'bootstrap_fixture'
   AND approver.issuer = 'https://grant-contract.example'
   AND approver.subject IN ('approver-one', 'approver-two');

INSERT INTO snarg_control.role_grant_episodes
    (request_id, tenant_id, membership_id, role_id, not_before, expires_at, request_digest)
SELECT q.request_id, q.tenant_id, q.membership_id, q.role_id,
       q.not_before, q.expires_at, q.request_digest
  FROM snarg_control.role_grant_requests AS q
 WHERE q.reason_code = 'bootstrap_fixture';

-- Each approver receives delegation only for the exact reader role in this tenant.
INSERT INTO snarg_control.tenant_role_delegations
    (tenant_id, grantor_membership_id, role_id, delegated_by_principal_id, policy_version)
SELECT m.tenant_id, m.membership_id, r.role_id, requester.principal_id, 1
  FROM snarg_control.memberships AS m
  JOIN snarg_control.principals AS p ON p.principal_id = m.principal_id
  JOIN snarg_control.roles AS r ON r.role_key = 'grant-contract.reader'
  JOIN snarg_control.principals AS requester
    ON requester.issuer = 'https://grant-contract.example'
   AND requester.subject = 'requester'
 WHERE m.tenant_id = 'grant-contract-tenant'
   AND p.issuer = 'https://grant-contract.example'
   AND p.subject IN ('approver-one', 'approver-two');

INSERT INTO snarg_control.tenants (tenant_id, display_name, status)
VALUES ('grant-contract-other-tenant', 'Other Grant Tenant', 'active');

INSERT INTO snarg_control.role_grant_requests
    (tenant_id, membership_id, role_id, requester_principal_id, request_digest, not_before, expires_at, reason_code)
SELECT 'grant-contract-tenant', m.membership_id, r.role_id, requester.principal_id,
       decode(repeat('11', 32), 'hex'), clock_timestamp(), clock_timestamp() + interval '1 day',
       'contract_test'
  FROM snarg_control.memberships AS m
  JOIN snarg_control.principals AS target ON target.principal_id = m.principal_id
  JOIN snarg_control.principals AS requester
    ON requester.issuer = 'https://grant-contract.example' AND requester.subject = 'requester'
  CROSS JOIN snarg_control.roles AS r
 WHERE m.tenant_id = 'grant-contract-tenant'
   AND target.issuer = 'https://grant-contract.example' AND target.subject = 'target'
   AND r.role_key = 'grant-contract.reader';


-- Seed distinct future-dated and already-expired episodes to prove their
-- timestamps are enforced by the effective authorization predicate.
INSERT INTO snarg_control.role_grant_requests
    (tenant_id, membership_id, role_id, requester_principal_id,
     request_digest, not_before, expires_at, reason_code)
SELECT m.tenant_id, m.membership_id, r.role_id, requester.principal_id,
       fixture.request_digest, fixture.not_before, fixture.expires_at,
       fixture.reason_code
  FROM snarg_control.memberships AS m
  JOIN snarg_control.principals AS target ON target.principal_id = m.principal_id
  JOIN snarg_control.roles AS r ON r.role_key = 'grant-contract.reader'
  JOIN snarg_control.principals AS requester
    ON requester.issuer = 'https://grant-contract.example'
   AND requester.subject = 'requester'
 CROSS JOIN (VALUES
       (decode(repeat('41', 32), 'hex'),
        clock_timestamp() + interval '1 day',
        clock_timestamp() + interval '2 days',
        'future_fixture'),
       (decode(repeat('42', 32), 'hex'),
        clock_timestamp() - interval '2 days',
        clock_timestamp() - interval '1 day',
        'expired_fixture')
 ) AS fixture(request_digest, not_before, expires_at, reason_code)
 WHERE m.tenant_id = 'grant-contract-tenant'
   AND target.issuer = 'https://grant-contract.example'
   AND target.subject = 'target';

INSERT INTO snarg_control.role_grant_approvals
    (request_id, request_digest, approver_principal_id, approval_expires_at)
SELECT q.request_id, q.request_digest, approver.principal_id,
       clock_timestamp() + interval '30 minutes'
  FROM snarg_control.role_grant_requests AS q
  CROSS JOIN snarg_control.principals AS approver
 WHERE q.reason_code IN ('future_fixture', 'expired_fixture')
   AND approver.issuer = 'https://grant-contract.example'
   AND approver.subject IN ('approver-one', 'approver-two');

INSERT INTO snarg_control.role_grant_episodes
    (request_id, tenant_id, membership_id, role_id, not_before, expires_at, request_digest)
SELECT q.request_id, q.tenant_id, q.membership_id, q.role_id,
       q.not_before, q.expires_at, q.request_digest
  FROM snarg_control.role_grant_requests AS q
 WHERE q.reason_code IN ('future_fixture', 'expired_fixture');

-- A legacy mutable assignment must not authorize without an effective
-- grant episode. The initial deny assertion below is therefore a direct
-- regression test against accidental membership_roles fallback.
INSERT INTO snarg_control.membership_roles
    (tenant_id, membership_id, role_id, granted_by)
SELECT m.tenant_id, m.membership_id, r.role_id, 'legacy-fixture-only'
  FROM snarg_control.memberships AS m
  JOIN snarg_control.principals AS p ON p.principal_id = m.principal_id
  JOIN snarg_control.roles AS r ON r.role_key = 'grant-contract.reader'
 WHERE m.tenant_id = 'grant-contract-tenant'
   AND p.issuer = 'https://grant-contract.example'
   AND p.subject = 'target';

-- Inject an audit-write failure for one revocation to prove the API's
-- grant row, audit row, and epoch update share a single transaction.
CREATE FUNCTION snarg_control.contract_reject_selected_audit()
RETURNS trigger
LANGUAGE plpgsql
AS $contract_audit_failure$
BEGIN
    IF NEW.correlation_id IN (
        'grant-contract:rollback-revoke',
        'grant-contract:rollback-delegation-revoke'
    ) THEN
        RAISE EXCEPTION 'injected audit failure for rollback contract';
    END IF;
    RETURN NEW;
END
$contract_audit_failure$;

CREATE TRIGGER contract_reject_selected_audit
BEFORE INSERT ON snarg_control.authority_audit
FOR EACH ROW EXECUTE FUNCTION snarg_control.contract_reject_selected_audit();

DO $tests$
DECLARE
    v_request bigint;
    v_tenant text;
    v_membership bigint;
    v_role bigint;
    v_digest bytea;
    v_not_before timestamptz;
    v_expires_at timestamptz;
    v_requester bigint;
    v_approver_one bigint;
    v_approver_two bigint;
    v_grant bigint;
    v_epoch_before bigint;
    v_epoch_after bigint;
    v_rejected boolean;
    v_target_membership bigint;
    v_standard_role bigint;
    v_delegation bigint;
    v_delegation_revocation bigint;
BEGIN
    SELECT request_id, tenant_id, membership_id, role_id, request_digest,
           not_before, expires_at, requester_principal_id
      INTO v_request, v_tenant, v_membership, v_role, v_digest,
           v_not_before, v_expires_at, v_requester
      FROM snarg_control.role_grant_requests
     WHERE reason_code = 'contract_test';

    SELECT principal_id INTO v_approver_one FROM snarg_control.principals
     WHERE subject = 'approver-one';
    SELECT principal_id INTO v_approver_two FROM snarg_control.principals
     WHERE subject = 'approver-two';

    SELECT m.membership_id INTO v_target_membership
      FROM snarg_control.memberships AS m
      JOIN snarg_control.principals AS p ON p.principal_id = m.principal_id
     WHERE m.tenant_id = v_tenant AND p.subject = 'target';
    SELECT role_id INTO v_standard_role FROM snarg_control.roles
     WHERE role_key = 'grant-contract.approver';

    -- An unverified transaction cannot create a delegation.
    DELETE FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;
    v_rejected := false;
    BEGIN
        PERFORM snarg_control.create_role_delegation(
            v_target_membership, v_standard_role, clock_timestamp(),
            clock_timestamp() + interval '1 hour',
            'contract_test', 'grant-contract:delegation-unverified');
    EXCEPTION WHEN insufficient_privilege THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'delegation creation accepted without verified identity';
    END IF;

    -- An ordinary member cannot create a delegation, even when target and
    -- role identifiers are valid.
    INSERT INTO snarg_identity.bindings
        (backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
         audience, operation_scope, membership_version, decision_id)
    VALUES (pg_backend_pid(), pg_current_xact_id()::text,
            v_tenant, 'target', 'human', 'https://grant-contract.example',
            'snarg-pq-postgresql', 'security.events.read',
            COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant), 0),
            decode('30112233445566778899aabbccddeeff', 'hex'));
    v_rejected := false;
    BEGIN
        PERFORM snarg_control.create_role_delegation(
            v_target_membership, v_standard_role, clock_timestamp(),
            clock_timestamp() + interval '1 hour',
            'contract_test', 'grant-contract:delegation-unauthorized');
    EXCEPTION WHEN insufficient_privilege THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'ordinary member created a role delegation';
    END IF;

    -- An approver with explicit delegate authority and an effective grant
    -- for the exact role can delegate only that role. Actor comes from binding.
    DELETE FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;
    INSERT INTO snarg_identity.bindings
        (backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
         audience, operation_scope, membership_version, decision_id)
    VALUES (pg_backend_pid(), pg_current_xact_id()::text,
            v_tenant, 'approver-one', 'human', 'https://grant-contract.example',
            'snarg-pq-postgresql', 'tenant.role_grants.delegate',
            COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant), 0),
            decode('40112233445566778899aabbccddeeff', 'hex'));
    SELECT authorization_epoch INTO v_epoch_before
      FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant;
    v_delegation := snarg_control.create_role_delegation(
        v_target_membership, v_standard_role, clock_timestamp(),
        clock_timestamp() + interval '1 hour',
        'contract_test', 'grant-contract:delegation-create');
    SELECT authorization_epoch INTO v_epoch_after
      FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant;
    IF v_epoch_after <= v_epoch_before THEN
        RAISE EXCEPTION 'delegation creation did not advance tenant epoch';
    END IF;
    IF (SELECT count(*) FROM snarg_control.authority_audit
         WHERE event_type = 'role_delegation.created'
           AND target_id = v_delegation::text
           AND actor_subject = 'approver-one'
           AND correlation_id = 'grant-contract:delegation-create') <> 1 THEN
        RAISE EXCEPTION 'delegation creation did not append verified actor audit';
    END IF;

    -- Unclassified roles default to privileged and cannot be delegated.
    v_rejected := false;
    BEGIN
        PERFORM snarg_control.create_role_delegation(
            v_target_membership, v_role, clock_timestamp(),
            clock_timestamp() + interval '1 hour',
            'contract_test', 'grant-contract:delegation-privileged-deny');
    EXCEPTION WHEN insufficient_privilege THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'unclassified privileged role was delegated';
    END IF;

    -- Failure after the revocation insert must roll back both history and epoch.
    SELECT authorization_epoch INTO v_epoch_before
      FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant;
    v_rejected := false;
    BEGIN
        PERFORM snarg_control.revoke_role_delegation(
            v_delegation, 'rollback_probe',
            'grant-contract:rollback-delegation-revoke');
    EXCEPTION WHEN raise_exception THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'injected delegation audit failure did not abort revocation';
    END IF;
    SELECT authorization_epoch INTO v_epoch_after
      FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant;
    IF v_epoch_after <> v_epoch_before
       OR EXISTS (SELECT 1 FROM snarg_control.tenant_role_delegation_revocations
                   WHERE delegation_id = v_delegation)
       OR EXISTS (SELECT 1 FROM snarg_control.authority_audit
                   WHERE correlation_id = 'grant-contract:rollback-delegation-revoke') THEN
        RAISE EXCEPTION 'failed delegation revocation left partial state';
    END IF;

    v_delegation_revocation := snarg_control.revoke_role_delegation(
        v_delegation, 'contract_test', 'grant-contract:delegation-revoke');
    SELECT authorization_epoch INTO v_epoch_after
      FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant;
    IF v_epoch_after <= v_epoch_before THEN
        RAISE EXCEPTION 'delegation revocation did not advance tenant epoch';
    END IF;
    IF (SELECT count(*) FROM snarg_control.authority_audit
         WHERE event_type = 'role_delegation.revoked'
           AND target_id = v_delegation::text
           AND actor_subject = 'approver-one'
           AND correlation_id = 'grant-contract:delegation-revoke') <> 1 THEN
        RAISE EXCEPTION 'delegation revocation did not append verified actor audit';
    END IF;

    v_rejected := false;
    BEGIN
        PERFORM snarg_control.revoke_role_delegation(
            v_delegation, 'duplicate', 'grant-contract:delegation-revoke-duplicate');
    EXCEPTION WHEN unique_violation THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'delegation accepted duplicate revocation';
    END IF;
    -- Unclassified roles fail closed to privileged; delegation has no wildcard.
    IF (SELECT classification FROM snarg_control.effective_role_classifications
         WHERE role_id = v_role) <> 'privileged' THEN
        RAISE EXCEPTION 'unclassified role did not default to privileged';
    END IF;
    IF EXISTS (
        SELECT 1
          FROM snarg_control.tenant_role_delegations
         WHERE tenant_id = v_tenant
           AND role_id = (SELECT role_id FROM snarg_control.roles
                           WHERE role_key = 'grant-contract.admin')
    ) THEN
        RAISE EXCEPTION 'delegation unexpectedly covers a different role';
    END IF;
    IF (SELECT count(*) FROM snarg_control.tenant_role_delegations
         WHERE tenant_id = v_tenant AND role_id = v_role) <> 2 THEN
        RAISE EXCEPTION 'exact role delegations missing or unexpectedly broad';
    END IF;


    v_rejected := false;
    BEGIN
        DELETE FROM snarg_identity.bindings
         WHERE backend_pid = pg_backend_pid()
           AND transaction_id = pg_current_xact_id()::text;
        INSERT INTO snarg_identity.bindings
            (backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
         audience, operation_scope, membership_version, decision_id)
        VALUES (pg_backend_pid(), pg_current_xact_id()::text,
                v_tenant, 'requester', 'human', 'https://grant-contract.example',
                'snarg-pq-postgresql', 'security.events.read',
                COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant), 0),
                decode('50112233445566778899aabbccddeeff', 'hex'));
        PERFORM snarg_control.record_role_grant_approval(
            v_request, v_digest, clock_timestamp() + interval '5 minutes');
    EXCEPTION WHEN insufficient_privilege THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'self-approval was accepted';
    END IF;

    -- An active human tenant member without the delegated permission is denied.
    DELETE FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;
    INSERT INTO snarg_identity.bindings
        (backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
         audience, operation_scope, membership_version, decision_id)
    VALUES (pg_backend_pid(), pg_current_xact_id()::text,
            v_tenant, 'target', 'human', 'https://grant-contract.example',
            'snarg-pq-postgresql', 'security.events.read',
            COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant), 0),
            decode('30112233445566778899aabbccddeeff', 'hex'));
    v_rejected := false;
    BEGIN
        PERFORM snarg_control.record_role_grant_approval(
            v_request, v_digest, clock_timestamp() + interval '5 minutes');
    EXCEPTION WHEN insufficient_privilege THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'ordinary active tenant member approved role grant';
    END IF;

    DELETE FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;
    INSERT INTO snarg_identity.bindings
        (backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
         audience, operation_scope, membership_version, decision_id)
    VALUES (pg_backend_pid(), pg_current_xact_id()::text,
            v_tenant, 'approver-one', 'human', 'https://grant-contract.example',
            'snarg-pq-postgresql', 'tenant.role_grants.approve',
            COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant), 0),
            decode('40112233445566778899aabbccddeeff', 'hex'));
    -- Emit the effective SECURITY DEFINER privilege context before the
    -- first successful-approval attempt. This distinguishes a rename/schema
    -- issue from an owner, ACL, or sequence-privilege mismatch.
    RAISE NOTICE 'approval privilege diagnostics: caller=%, session=%, function_owner=%, security_definer=%, schema_usage=%, table_insert=%, column_select=%, sequence_usage=%, sequence_select=%',
        current_user,
        session_user,
        pg_get_userbyid((
            SELECT p.proowner
              FROM pg_catalog.pg_proc AS p
             WHERE p.oid = 'snarg_control.record_role_grant_approval(bigint,bytea,timestamp with time zone)'::regprocedure
        )),
        (
            SELECT p.prosecdef
              FROM pg_catalog.pg_proc AS p
             WHERE p.oid = 'snarg_control.record_role_grant_approval(bigint,bytea,timestamp with time zone)'::regprocedure
        ),
        has_schema_privilege(
            'snarg_identity_verifier_owner', 'snarg_control', 'USAGE'),
        has_table_privilege(
            'snarg_identity_verifier_owner', 'snarg_control.role_grant_approvals', 'INSERT'),
        has_column_privilege(
            'snarg_identity_verifier_owner',
            'snarg_control.role_grant_approvals', 'approval_id', 'SELECT'),
        has_sequence_privilege(
            'snarg_identity_verifier_owner',
            'snarg_control.role_grant_approvals_approval_id_seq', 'USAGE'),
        has_sequence_privilege(
            'snarg_identity_verifier_owner',
            'snarg_control.role_grant_approvals_approval_id_seq', 'SELECT');

    PERFORM snarg_control.record_role_grant_approval(
        v_request, v_digest, clock_timestamp() + interval '5 minutes');

    -- A valid principal bound to a different tenant cannot approve this request.
    DELETE FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;
    INSERT INTO snarg_identity.bindings
        (backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
         audience, operation_scope, membership_version, decision_id)
    VALUES (pg_backend_pid(), pg_current_xact_id()::text,
            'grant-contract-other-tenant', 'approver-two', 'human',
            'https://grant-contract.example', 'snarg-pq-postgresql', 'tenant.role_grants.approve',
            COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = 'grant-contract-other-tenant'), 0),
            decode('60112233445566778899aabbccddeeff', 'hex'));
    v_rejected := false;
    BEGIN
        PERFORM snarg_control.record_role_grant_approval(
            v_request, v_digest, clock_timestamp() + interval '5 minutes');
    EXCEPTION WHEN insufficient_privilege THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'cross-tenant approval was accepted';
    END IF;

    v_rejected := false;
    BEGIN
        INSERT INTO snarg_control.role_grant_episodes
            (request_id, tenant_id, membership_id, role_id, not_before, expires_at, request_digest)
        VALUES (v_request, v_tenant, v_membership, v_role, v_not_before, v_expires_at, v_digest);
    EXCEPTION WHEN insufficient_privilege THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'single approval was sufficient';
    END IF;

    DELETE FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;
    INSERT INTO snarg_identity.bindings
        (backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
         audience, operation_scope, membership_version, decision_id)
    VALUES (pg_backend_pid(), pg_current_xact_id()::text,
            v_tenant, 'approver-two', 'human', 'https://grant-contract.example',
            'snarg-pq-postgresql', 'tenant.role_grants.approve',
            COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant), 0),
            decode('70112233445566778899aabbccddeeff', 'hex'));
    PERFORM snarg_control.record_role_grant_approval(
        v_request, v_digest, clock_timestamp() + interval '5 minutes');

    IF has_table_privilege('snarg_broker_runtime',
            'snarg_control.role_grant_approvals', 'INSERT') THEN
        RAISE EXCEPTION 'broker runtime can directly forge approval rows';
    END IF;
    IF NOT has_function_privilege('snarg_broker_runtime',
            'snarg_control.activate_role_grant(bigint,bytea,text)', 'EXECUTE')
       OR NOT has_function_privilege('snarg_broker_runtime',
            'snarg_control.revoke_role_grant(bigint,text,text)', 'EXECUTE') THEN
        RAISE EXCEPTION 'broker runtime cannot call atomic grant lifecycle APIs';
    END IF;
    IF has_table_privilege('snarg_identity_verifier_owner',
            'snarg_control.role_grant_episodes', 'INSERT')
       OR has_table_privilege('snarg_identity_verifier_owner',
            'snarg_control.role_grant_revocations', 'INSERT') THEN
        RAISE EXCEPTION 'assertion verifier can bypass dedicated grant mutator APIs';
    END IF;
    IF (SELECT rolcanlogin OR rolsuper OR rolbypassrls
          FROM pg_catalog.pg_roles
         WHERE rolname = 'snarg_role_grant_mutator_owner') THEN
        RAISE EXCEPTION 'grant mutator owner is not a constrained NOLOGIN role';
    END IF;
    IF NOT has_function_privilege('snarg_broker_runtime',
            'snarg_control.record_role_grant_approval(bigint,bytea,timestamp with time zone)',
            'EXECUTE') THEN
        RAISE EXCEPTION 'broker runtime cannot call verified approval API';
    END IF;

    IF snarg_control.authorize_operation(
        'https://grant-contract.example', 'target', 'human',
        v_tenant, 'security.events', 'read'
    ) THEN
        RAISE EXCEPTION 'target was authorized before an effective grant existed';
    END IF;

    IF snarg_control.authorize_operation(
        'https://grant-contract.example', 'target', 'human',
        v_tenant, 'security.future', 'read'
    ) THEN
        RAISE EXCEPTION 'future-dated grant authorized too early';
    END IF;
    IF snarg_control.authorize_operation(
        'https://grant-contract.example', 'target', 'human',
        v_tenant, 'security.expired', 'read'
    ) THEN
        RAISE EXCEPTION 'expired grant authorized an operation';
    END IF;

    SELECT authorization_epoch INTO v_epoch_before
      FROM snarg_control.tenant_authority_state
     WHERE tenant_id = v_tenant;

    -- The activation actor is derived from the verified transaction binding;
    -- no actor or tenant argument is accepted by the mutation API.
    DELETE FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;
    INSERT INTO snarg_identity.bindings
        (backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
         audience, operation_scope, membership_version, decision_id)
    VALUES (pg_backend_pid(), pg_current_xact_id()::text,
            v_tenant, 'approver-one', 'human', 'https://grant-contract.example',
            'snarg-pq-postgresql', 'tenant.role_grants.activate',
            COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant), 0),
            decode('40112233445566778899aabbccddeeff', 'hex'));

    v_grant := snarg_control.activate_role_grant(
        v_request, v_digest, 'grant-contract:activation-1');

    SELECT authorization_epoch INTO v_epoch_after
      FROM snarg_control.tenant_authority_state
     WHERE tenant_id = v_tenant;
    IF v_epoch_after <= v_epoch_before THEN
        RAISE EXCEPTION 'grant insertion did not advance tenant authorization epoch';
    END IF;
    IF (SELECT count(*) FROM snarg_control.authority_audit
         WHERE tenant_id = v_tenant
           AND event_type = 'role_grant.activated'
           AND target_id = v_grant::text
           AND actor_issuer = 'https://grant-contract.example'
           AND actor_subject = 'approver-one'
           AND correlation_id = 'grant-contract:activation-1') <> 1 THEN
        RAISE EXCEPTION 'grant activation did not append exactly one verified-actor audit event';
    END IF;
    IF NOT snarg_control.authorize_operation(
        'https://grant-contract.example', 'target', 'human',
        v_tenant, 'security.events', 'read'
    ) THEN
        RAISE EXCEPTION 'active unexpired grant episode did not authorize operation';
    END IF;

    -- Successful activation advances the tenant authorization epoch.
    -- Refresh the verifier-owned binding before the duplicate attempt so
    -- this test reaches the idempotency constraint with a current identity.
    DELETE FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;
    INSERT INTO snarg_identity.bindings
        (backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
         audience, operation_scope, membership_version, decision_id)
    VALUES (pg_backend_pid(), pg_current_xact_id()::text,
            v_tenant, 'approver-one', 'human', 'https://grant-contract.example',
            'snarg-pq-postgresql', 'tenant.role_grants.activate',
            COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant), 0),
            decode('40112233445566778899aabbccddeeff', 'hex'));

    -- A second activation of the same immutable request must not create a
    -- second grant episode or a second activation audit event.
    v_rejected := false;
    BEGIN
        PERFORM snarg_control.activate_role_grant(
            v_request, v_digest, 'grant-contract:activation-duplicate');
    EXCEPTION WHEN unique_violation THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'grant request accepted duplicate activation';
    END IF;
    IF (SELECT count(*) FROM snarg_control.role_grant_episodes
         WHERE request_id = v_request) <> 1 THEN
        RAISE EXCEPTION 'duplicate activation created more than one grant episode';
    END IF;
    IF EXISTS (SELECT 1 FROM snarg_control.authority_audit
                WHERE correlation_id = 'grant-contract:activation-duplicate') THEN
        RAISE EXCEPTION 'duplicate activation appended an audit event';
    END IF;

    -- Revoke approver-two's effective approval grant after both approvals
    -- have been recorded. A fresh activation attempt must fail specifically
    -- because the approver's authority is no longer live (not merely because
    -- the request already has a grant episode).
    INSERT INTO snarg_control.role_grant_revocations
        (grant_episode_id, revoker_principal_id, reason_code, correlation_id)
    SELECT ge.grant_episode_id, v_requester, 'approver_authority_revoked',
           'grant-contract:revoke-approver-authority'
      FROM snarg_control.role_grant_episodes AS ge
      JOIN snarg_control.role_grant_requests AS q
        ON q.request_id = ge.request_id
      JOIN snarg_control.memberships AS m
        ON m.membership_id = ge.membership_id
      JOIN snarg_control.principals AS p
        ON p.principal_id = m.principal_id
     WHERE q.reason_code = 'bootstrap_fixture'
       AND p.subject = 'approver-two';
    v_rejected := false;
    BEGIN
        PERFORM snarg_control.activate_role_grant(
            v_request, v_digest, 'grant-contract:activation-after-approver-revoke');
    EXCEPTION WHEN insufficient_privilege THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'activation accepted an approval from an approver whose live capability was revoked';
    END IF;
    IF EXISTS (SELECT 1 FROM snarg_control.authority_audit
                WHERE correlation_id = 'grant-contract:activation-after-approver-revoke') THEN
        RAISE EXCEPTION 'rejected activation appended an audit event';
    END IF;

    v_rejected := false;
    BEGIN
        UPDATE snarg_control.role_grant_episodes
           SET expires_at = expires_at + interval '1 day'
         WHERE grant_episode_id = v_grant;
    EXCEPTION WHEN SQLSTATE '55000' THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'grant expiry was mutable in place';
    END IF;

    SELECT authorization_epoch INTO v_epoch_before
      FROM snarg_control.tenant_authority_state
     WHERE tenant_id = v_tenant;

    -- Revocation requires its own exact operation scope and a current epoch.
    DELETE FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;
    INSERT INTO snarg_identity.bindings
        (backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
         audience, operation_scope, membership_version, decision_id)
    VALUES (pg_backend_pid(), pg_current_xact_id()::text,
            v_tenant, 'approver-one', 'human', 'https://grant-contract.example',
            'snarg-pq-postgresql', 'tenant.role_grants.revoke',
            COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant), 0),
            decode('41112233445566778899aabbccddeeff', 'hex'));

    -- If the audit append fails after the revocation insert/epoch trigger,
    -- the function call must roll back every effect and preserve authorization.
    v_rejected := false;
    BEGIN
        PERFORM snarg_control.revoke_role_grant(
            v_grant, 'rollback_probe', 'grant-contract:rollback-revoke');
    EXCEPTION WHEN raise_exception THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'injected audit failure did not abort grant revocation';
    END IF;
    SELECT authorization_epoch INTO v_epoch_after
      FROM snarg_control.tenant_authority_state
     WHERE tenant_id = v_tenant;
    IF v_epoch_after <> v_epoch_before THEN
        RAISE EXCEPTION 'failed revocation changed authorization epoch';
    END IF;
    IF EXISTS (SELECT 1 FROM snarg_control.role_grant_revocations
                WHERE grant_episode_id = v_grant) THEN
        RAISE EXCEPTION 'failed revocation left a durable revocation row';
    END IF;
    IF EXISTS (SELECT 1 FROM snarg_control.authority_audit
                WHERE correlation_id = 'grant-contract:rollback-revoke') THEN
        RAISE EXCEPTION 'failed revocation left a durable audit row';
    END IF;
    IF NOT snarg_control.authorize_operation(
        'https://grant-contract.example', 'target', 'human',
        v_tenant, 'security.events', 'read'
    ) THEN
        RAISE EXCEPTION 'failed revocation incorrectly removed effective authorization';
    END IF;

    -- The rollback probe leaves the epoch unchanged; establish a fresh
    -- verifier binding for the actual revocation operation.
    DELETE FROM snarg_identity.bindings
     WHERE backend_pid = pg_backend_pid()
       AND transaction_id = pg_current_xact_id()::text;
    INSERT INTO snarg_identity.bindings
        (backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
         audience, operation_scope, membership_version, decision_id)
    VALUES (pg_backend_pid(), pg_current_xact_id()::text,
            v_tenant, 'approver-one', 'human', 'https://grant-contract.example',
            'snarg-pq-postgresql', 'tenant.role_grants.revoke',
            COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant), 0),
            decode('42112233445566778899aabbccddeeff', 'hex'));

    PERFORM snarg_control.revoke_role_grant(
        v_grant, 'emergency_revoke_test', 'grant-contract:revocation-1');

    SELECT authorization_epoch INTO v_epoch_after
      FROM snarg_control.tenant_authority_state
     WHERE tenant_id = v_tenant;
    IF v_epoch_after <= v_epoch_before THEN
        RAISE EXCEPTION 'grant revocation did not advance tenant authorization epoch';
    END IF;
    IF (SELECT count(*) FROM snarg_control.authority_audit
         WHERE tenant_id = v_tenant
           AND event_type = 'role_grant.revoked'
           AND target_id = v_grant::text
           AND actor_issuer = 'https://grant-contract.example'
           AND actor_subject = 'approver-one'
           AND correlation_id = 'grant-contract:revocation-1') <> 1 THEN
        RAISE EXCEPTION 'grant revocation did not append exactly one verified-actor audit event';
    END IF;
    IF snarg_control.authorize_operation(
        'https://grant-contract.example', 'target', 'human',
        v_tenant, 'security.events', 'read'
    ) THEN
        RAISE EXCEPTION 'revoked grant episode continued to authorize operation';
    END IF;

    v_rejected := false;
    BEGIN
        -- The first revocation advanced the tenant epoch. Refresh the binding
        -- so the duplicate test exercises the uniqueness guard, not stale auth.
        DELETE FROM snarg_identity.bindings
         WHERE backend_pid = pg_backend_pid()
           AND transaction_id = pg_current_xact_id()::text;
        INSERT INTO snarg_identity.bindings
            (backend_pid, transaction_id, tenant_id, subject_id, actor_type, issuer,
             audience, operation_scope, membership_version, decision_id)
        VALUES (pg_backend_pid(), pg_current_xact_id()::text,
                v_tenant, 'approver-one', 'human', 'https://grant-contract.example',
                'snarg-pq-postgresql', 'tenant.role_grants.revoke',
                COALESCE((SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = v_tenant), 0),
                decode('43112233445566778899aabbccddeeff', 'hex'));
        PERFORM snarg_control.revoke_role_grant(
            v_grant, 'duplicate_revoke_test', 'grant-contract:revocation-2');
    EXCEPTION WHEN unique_violation THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'grant episode accepted duplicate revocation';
    END IF;

    v_rejected := false;
    BEGIN
        DELETE FROM snarg_control.role_grant_approvals WHERE request_id = v_request;
    EXCEPTION WHEN SQLSTATE '55000' THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN
        RAISE EXCEPTION 'approval history was deletable';
    END IF;
END
$tests$;

ROLLBACK;
