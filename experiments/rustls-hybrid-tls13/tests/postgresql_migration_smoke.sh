#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0001_agent_authority.sql"

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$MIGRATION"
EXECUTION_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0002_durable_tool_execution.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$EXECUTION_MIGRATION"
TENANT_RLS_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0003_tenant_row_level_security.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$TENANT_RLS_MIGRATION"
PROVIDER_LEDGER_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0004_provider_attempt_ledger.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$PROVIDER_LEDGER_MIGRATION"
WORKLOAD_IDENTITY_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0005_workload_identity_registry.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$WORKLOAD_IDENTITY_MIGRATION"
VERIFIER_PROFILE_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0006_workload_verifier_profiles.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$VERIFIER_PROFILE_MIGRATION"
VERIFIER_PROFILE_LIFECYCLE_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0007_verifier_profile_immutable_lifecycle.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$VERIFIER_PROFILE_LIFECYCLE_MIGRATION"
VERIFIER_PROFILE_VERSION_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0008_verifier_profile_version_reservations.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$VERIFIER_PROFILE_VERSION_MIGRATION"
MODEL_POLICY_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0009_agent_model_policy_registry.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$MODEL_POLICY_MIGRATION"

# Exercise RLS as a non-owner role; table owners/superusers bypass RLS unless FORCE is set,
# so this explicitly switches to a least-privilege role.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE aegis_tenant_test NOLOGIN;
GRANT USAGE ON SCHEMA aegis_authority TO aegis_tenant_test;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA aegis_authority TO aegis_tenant_test;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.agents (
    tenant_id, agent_id, display_name, purpose, owner_subject_id,
    agent_type, environment, status, model_policy_id
) VALUES (
    'tenant-a', 'agent-a', 'Inventory reader', 'Read approved SaaS inventory',
    'human:owner-a', 'governance', 'test', 'active', 'model-policy:readonly'
);

INSERT INTO aegis_authority.agent_invocation_bindings (
    tenant_id, agent_id, binding_id, principal_type, subject_id,
    environment, not_before, expires_at, created_by
) VALUES (
    'tenant-a', 'agent-a', 'binding-a', 'human', 'human:operator-a',
    'test', clock_timestamp() - interval '1 minute',
    clock_timestamp() + interval '1 hour', 'human:admin-a'
);

INSERT INTO aegis_authority.tool_grants (
    tenant_id, agent_id, grant_id, grant_version, tool_id, operation_id,
    schema_version, side_effect_class, resource_scope, constraints,
    not_before, expires_at, created_by
) VALUES (
    'tenant-a', 'agent-a', 'grant-a', 1, 'saas.inventory', 'list',
    1, 'read', '{"resource_type":"application","ids":["app:crm"]}'::jsonb,
    '{}'::jsonb, clock_timestamp() - interval '1 minute',
    clock_timestamp() + interval '1 hour', 'human:admin-a'
);

INSERT INTO aegis_authority.agent_audit_events (
    event_id, tenant_id, agent_id, event_type, actor_principal_type,
    actor_subject_id, correlation_id, decision, reason_code
) VALUES (
    'event-a', 'tenant-a', 'agent-a', 'authorization_decision', 'human',
    'human:operator-a', 'corr-a', 'allow', 'test_smoke'
);
SQL

# Model-policy registry: explicit publication, exact revision binding, and one-way lifecycle.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.agent_model_policies (
 tenant_id, policy_id, display_name, owner_subject_id, status
) VALUES ('tenant-a', 'policy-a', 'Approved read-only model policy', 'human:policy-owner', 'active');

INSERT INTO aegis_authority.agent_model_policy_revisions (
 tenant_id, policy_id, policy_version, schema_version, policy_document,
 policy_digest, status, created_by
) VALUES (
 'tenant-a', 'policy-a', 1, 1,
 '{"allowed_models":["model-artifact:sha256:abc"],"data_egress":"private","tool_capabilities":["saas.inventory:list"]}'::jsonb,
 decode(repeat('ab', 32), 'hex'), 'draft', 'human:policy-owner'
);

UPDATE aegis_authority.agent_model_policy_revisions
 SET status='published', published_by='human:security-approver',
     published_at=clock_timestamp(), row_version=row_version+1
 WHERE tenant_id='tenant-a' AND policy_id='policy-a' AND policy_version=1;

INSERT INTO aegis_authority.agent_model_policy_bindings (
 tenant_id, agent_id, binding_id, policy_id, policy_version, environment,
 status, not_before, expires_at, created_by
) VALUES (
 'tenant-a', 'agent-a', 'model-binding-a', 'policy-a', 1, 'test',
 'active', clock_timestamp()-interval '1 minute',
 clock_timestamp()+interval '1 hour', 'human:security-approver'
);

INSERT INTO aegis_authority.agent_model_policy_audit_events (
 tenant_id, event_id, policy_id, policy_version, agent_id, binding_id,
 event_type, actor_subject_id, correlation_id, reason_code, evidence_digest
) VALUES (
 'tenant-a', 'model-policy-event-a', 'policy-a', 1, 'agent-a', 'model-binding-a',
 'policy_binding_created', 'human:security-approver', 'model-policy-corr-a',
 'smoke_test', decode(repeat('cd', 32), 'hex')
);
SQL

# A binding cannot reference an unpublished revision.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.agent_model_policy_revisions (
 tenant_id, policy_id, policy_version, schema_version, policy_document,
 policy_digest, status, created_by
) VALUES (
 'tenant-a', 'policy-a', 2, 1, '{"allowed_models":[]}'::jsonb,
 decode(repeat('ef', 32), 'hex'), 'draft', 'human:policy-owner'
);
INSERT INTO aegis_authority.agent_model_policy_bindings (
 tenant_id, agent_id, binding_id, policy_id, policy_version, environment,
 status, not_before, created_by
) VALUES (
 'tenant-a', 'agent-a', 'model-binding-draft', 'policy-a', 2, 'test',
 'active', clock_timestamp(), 'human:attacker'
);
SQL
then
  echo "ERROR: agent binding accepted an unpublished model policy revision" >&2
  exit 1
fi

# Published policy content and digest cannot be changed in place.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.agent_model_policy_revisions
 SET policy_document='{"allowed_models":["model-artifact:unapproved"]}'::jsonb,
     row_version=row_version+1
 WHERE tenant_id='tenant-a' AND policy_id='policy-a' AND policy_version=1;
"; then
  echo "ERROR: published model policy revision content unexpectedly changed" >&2
  exit 1
fi

# Disable is terminal for a policy identity; reactivation is forbidden.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.agent_model_policies
 SET status='disabled', row_version=row_version+1, updated_at=clock_timestamp()
 WHERE tenant_id='tenant-a' AND policy_id='policy-a';
"
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.agent_model_policies
 SET status='active', row_version=row_version+1, updated_at=clock_timestamp()
 WHERE tenant_id='tenant-a' AND policy_id='policy-a';
"; then
  echo "ERROR: disabled model policy identity unexpectedly reactivated" >&2
  exit 1
fi

# Binding lifecycle is one-way; a disabled binding cannot be reactivated.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.agent_model_policy_bindings
 SET status='disabled', row_version=row_version+1, updated_at=clock_timestamp()
 WHERE tenant_id='tenant-a' AND agent_id='agent-a' AND binding_id='model-binding-a';
"
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.agent_model_policy_bindings
 SET status='active', row_version=row_version+1, updated_at=clock_timestamp()
 WHERE tenant_id='tenant-a' AND agent_id='agent-a' AND binding_id='model-binding-a';
"; then
  echo "ERROR: disabled agent model policy binding unexpectedly reactivated" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.agent_model_policy_audit_events
 SET reason_code='tampered' WHERE event_id='model-policy-event-a';
"; then
  echo "ERROR: model policy audit UPDATE unexpectedly succeeded" >&2
  exit 1
fi



# Model-policy registry RLS: each of the four new tables is tenant-isolated.
for table in agent_model_policies agent_model_policy_revisions agent_model_policy_bindings agent_model_policy_audit_events; do
  psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<SQL | grep -qx 1
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT count(*) FROM aegis_authority.${table} WHERE tenant_id = 'tenant-a';
ROLLBACK;
SQL
  psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<SQL | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.${table} WHERE tenant_id = 'tenant-a';
ROLLBACK;
SQL
  psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<SQL | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SELECT count(*) FROM aegis_authority.${table} WHERE tenant_id = 'tenant-a';
ROLLBACK;
SQL
done

# Missing tenant context must deny writes to the new registry.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
INSERT INTO aegis_authority.agent_model_policies (
 tenant_id, policy_id, display_name, owner_subject_id, status
) VALUES ('tenant-a', 'policy-no-context', 'Must be denied', 'human:owner', 'active');
COMMIT;
SQL
then
  echo "ERROR: model-policy registry allowed an insert without tenant context" >&2
  exit 1
fi

# A tenant-A context cannot insert a tenant-B model-policy identity.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
INSERT INTO aegis_authority.agent_model_policies (
 tenant_id, policy_id, display_name, owner_subject_id, status
) VALUES ('tenant-b', 'policy-cross-tenant', 'Must be denied', 'human:owner-b', 'active');
COMMIT;
SQL
then
  echo "ERROR: model-policy registry allowed a cross-tenant insert" >&2
  exit 1
fi

# Workload identity registry: only public certificate metadata is persisted.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.workload_trust_issuers (
 tenant_id, issuer_id, environment, trust_domain, issuer_name,
 certificate_fingerprint, status, not_before, not_after, created_by
) VALUES (
 'tenant-a', 'issuer-a', 'test', 'tenant-a.test.workloads.example', 'Test issuer',
 decode(repeat('aa', 32), 'hex'), 'active',
 clock_timestamp() - interval '1 day', clock_timestamp() + interval '365 days',
 'human:security-admin'
);

INSERT INTO aegis_authority.workload_verifier_profiles (
 tenant_id, profile_id, profile_version, issuer_id, environment,
 trust_anchor_sha256, status, not_before, not_after, created_by
) VALUES (
 'tenant-a', 'profile-prod-root-a', 1, 'issuer-a', 'test',
 decode(repeat('aa', 32), 'hex'), 'active',
 clock_timestamp() - interval '1 hour', clock_timestamp() + interval '30 days',
 'human:security-admin'
);

INSERT INTO aegis_authority.workload_verifier_profile_audit_events (
 tenant_id, event_id, profile_id, profile_version, event_type,
 actor_subject_id, correlation_id, reason_code
) VALUES (
 'tenant-a', 'profile-event-a', 'profile-prod-root-a', 1, 'profile_activated',
 'human:security-admin', 'profile-corr-a', 'smoke_test'
);

INSERT INTO aegis_authority.workload_identities (
 tenant_id, workload_id, principal_subject_id, environment, dns_san,
 status, created_by
) VALUES (
 'tenant-a', 'workload-a', 'service:payments', 'test',
 'payments.test.workloads.example', 'active', 'human:security-admin'
);

INSERT INTO aegis_authority.workload_certificates (
 tenant_id, certificate_id, workload_id, issuer_id, environment, dns_san,
 certificate_serial_hex, certificate_fingerprint,
 certificate_not_before, certificate_not_after,
 registration_not_before, registration_not_after,
 status, activated_at, created_by
) VALUES (
 'tenant-a', 'cert-a', 'workload-a', 'issuer-a', 'test',
 'payments.test.workloads.example', '01ab',
 decode(repeat('bb', 32), 'hex'),
 clock_timestamp() - interval '1 day', clock_timestamp() + interval '30 days',
 clock_timestamp() - interval '12 hours', clock_timestamp() + interval '29 days',
 'active', clock_timestamp(), 'human:security-admin'
);

INSERT INTO aegis_authority.workload_identity_audit_events (
 tenant_id, event_id, event_type, workload_id, certificate_id, issuer_id,
 actor_subject_id, correlation_id, reason_code
) VALUES (
 'tenant-a', 'workload-event-a', 'certificate_activated', 'workload-a',
 'cert-a', 'issuer-a', 'human:security-admin', 'workload-corr-a', 'smoke_test'
);
SQL

# The verifier profile's anchor must be the configured registered issuer fingerprint.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.workload_verifier_profiles (
 tenant_id, profile_id, profile_version, issuer_id, environment,
 trust_anchor_sha256, status, not_before, not_after, created_by
) VALUES (
 'tenant-a', 'profile-wrong-root', 1, 'issuer-a', 'test',
 decode(repeat('cc', 32), 'hex'), 'active',
 clock_timestamp() - interval '1 hour', clock_timestamp() + interval '1 day',
 'human:attacker'
);
SQL
then
  echo "ERROR: verifier profile accepted a trust anchor not registered to its issuer" >&2
  exit 1
fi

# Use a dedicated fixture so lifecycle tests do not alter the active profile used below.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.workload_verifier_profiles (
 tenant_id, profile_id, profile_version, issuer_id, environment,
 trust_anchor_sha256, status, not_before, not_after, created_by
) VALUES (
 'tenant-a', 'profile-lifecycle-test', 1, 'issuer-a', 'test',
 decode(repeat('aa', 32), 'hex'), 'active',
 clock_timestamp() - interval '1 hour', clock_timestamp() + interval '30 days',
 'human:security-admin'
);
SQL

# Immutable verifier identity, trust anchor, and validity window cannot be edited in place.
for mutation in "profile_version = 2" "issuer_id = 'issuer-other'" "trust_anchor_sha256 = decode(repeat('cc', 32), 'hex')" "not_after = not_after + interval '1 day'"; do
  if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
    UPDATE aegis_authority.workload_verifier_profiles
    SET ${mutation}, row_version = row_version + 1, updated_at = clock_timestamp() + interval '1 second'
    WHERE tenant_id = 'tenant-a' AND profile_id = 'profile-lifecycle-test' AND profile_version = 1;
  "; then
    echo "ERROR: immutable verifier profile field unexpectedly changed: ${mutation}" >&2
    exit 1
  fi
done

# Lifecycle transitions are one-way: active cannot be reactivated after disable;
# every accepted update advances the row version exactly once.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
UPDATE aegis_authority.workload_verifier_profiles
SET status = 'disabled', row_version = row_version + 1,
    updated_at = clock_timestamp() + interval '1 second'
WHERE tenant_id = 'tenant-a' AND profile_id = 'profile-lifecycle-test' AND profile_version = 1;
SQL
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.workload_verifier_profiles
 SET status = 'active', row_version = row_version + 1,
     updated_at = clock_timestamp() + interval '2 seconds'
 WHERE tenant_id = 'tenant-a' AND profile_id = 'profile-lifecycle-test' AND profile_version = 1;
"; then
  echo "ERROR: disabled verifier profile unexpectedly reactivated" >&2
  exit 1
fi
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.workload_verifier_profiles
 SET status = 'revoked', row_version = row_version + 2,
     updated_at = clock_timestamp() + interval '3 seconds'
 WHERE tenant_id = 'tenant-a' AND profile_id = 'profile-lifecycle-test' AND profile_version = 1;
"; then
  echo "ERROR: verifier profile accepted a non-unit row_version increment" >&2
  exit 1
fi

# Profile rows are visible only in the matching tenant context.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 1
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT count(*) FROM aegis_authority.workload_verifier_profiles
 WHERE profile_id = 'profile-prod-root-a' AND profile_version = 1 AND status = 'active';
ROLLBACK;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.workload_verifier_profiles
 WHERE profile_id = 'profile-prod-root-a';
ROLLBACK;
SQL

# Profile audit history is append-only.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.workload_verifier_profile_audit_events
 SET reason_code = 'tampered'
 WHERE event_id = 'profile-event-a';
"; then
  echo "ERROR: verifier profile audit UPDATE unexpectedly succeeded" >&2
  exit 1
fi

# Registry rows are visible only in the matching tenant context.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 1
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT count(*) FROM aegis_authority.workload_certificates
 WHERE certificate_id = 'cert-a' AND status = 'active';
ROLLBACK;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.workload_certificates
 WHERE certificate_id = 'cert-a';
ROLLBACK;
SQL

# A tenant-A transaction cannot create tenant-B issuer, identity, certificate, or audit rows.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
INSERT INTO aegis_authority.workload_trust_issuers (
 tenant_id, issuer_id, environment, trust_domain, issuer_name,
 certificate_fingerprint, status, not_before, not_after, created_by
) VALUES (
 'tenant-b', 'cross-issuer', 'test', 'tenant-b.test.workloads.example', 'Cross tenant',
 decode(repeat('cc', 32), 'hex'), 'active',
 clock_timestamp() - interval '1 day', clock_timestamp() + interval '1 day',
 'human:attacker'
);
COMMIT;
SQL
then
  echo "ERROR: workload issuer RLS allowed a cross-tenant insert" >&2
  exit 1
fi

# Certificate-to-workload and certificate-to-issuer composite FKs reject cross-tenant references.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 INSERT INTO aegis_authority.workload_certificates (
  tenant_id, certificate_id, workload_id, issuer_id, environment, dns_san,
  certificate_serial_hex, certificate_fingerprint,
  certificate_not_before, certificate_not_after,
  registration_not_before, registration_not_after, status, created_by
 ) VALUES (
  'tenant-b', 'cross-cert', 'workload-a', 'issuer-a', 'test',
  'payments.test.workloads.example', '02ab', decode(repeat('dd', 32), 'hex'),
  clock_timestamp() - interval '1 day', clock_timestamp() + interval '1 day',
  clock_timestamp() - interval '1 day', clock_timestamp() + interval '23 hours',
  'pending', 'human:attacker'
 );
"; then
  echo "ERROR: cross-tenant workload certificate FK unexpectedly succeeded" >&2
  exit 1
fi

# Lifecycle audit history is append-only.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.workload_identity_audit_events
 SET reason_code = 'tampered'
 WHERE event_id = 'workload-event-a';
"; then
  echo "ERROR: workload identity audit UPDATE unexpectedly succeeded" >&2
  exit 1
fi

# Revoke the certificate and prove the authoritative state changes.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
UPDATE aegis_authority.workload_certificates
SET status = 'revoked', revoked_at = clock_timestamp(),
    reason_code = 'smoke_revocation', row_version = row_version + 1,
    updated_at = clock_timestamp()
WHERE tenant_id = 'tenant-a' AND certificate_id = 'cert-a';

INSERT INTO aegis_authority.workload_identity_audit_events (
 tenant_id, event_id, event_type, workload_id, certificate_id, issuer_id,
 actor_subject_id, correlation_id, reason_code
) VALUES (
 'tenant-a', 'workload-event-revoked', 'certificate_revoked', 'workload-a',
 'cert-a', 'issuer-a', 'human:security-admin', 'workload-corr-revoke',
 'smoke_revocation'
);
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align --command="
 SELECT status = 'revoked' AND revoked_at IS NOT NULL
 FROM aegis_authority.workload_certificates
 WHERE tenant_id = 'tenant-a' AND certificate_id = 'cert-a';
" | grep -qx t

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 1
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT count(*) FROM aegis_authority.agents WHERE agent_id = 'agent-a';
ROLLBACK;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SELECT set_config('aegis.tenant_id', 'tenant-a', true);
INSERT INTO aegis_authority.agents (
 tenant_id, agent_id, display_name, purpose, owner_subject_id,
 agent_type, environment, status, model_policy_id
) VALUES ('tenant-b', 'rls-cross-tenant', 'Must be blocked', 'RLS negative test',
          'human:owner-b', 'test', 'test', 'pending', 'model-policy:test');
COMMIT;
SQL
then
  echo "ERROR: PostgreSQL RLS allowed a cross-tenant insert" >&2
  exit 1
fi

# Tenant-scoped composite foreign keys must reject a foreign-tenant binding.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
  INSERT INTO aegis_authority.agent_invocation_bindings (
    tenant_id, agent_id, binding_id, principal_type, subject_id,
    environment, not_before, expires_at, created_by
  ) VALUES (
    'tenant-b', 'agent-a', 'binding-cross-tenant', 'human', 'human:operator-b',
    'test', clock_timestamp(), clock_timestamp() + interval '1 hour', 'human:admin-b'
  );
"; then
  echo "ERROR: cross-tenant binding unexpectedly succeeded" >&2
  exit 1
fi

# The audit trigger must reject both mutation classes.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
  UPDATE aegis_authority.agent_audit_events
  SET reason_code = 'tampered'
  WHERE event_id = 'event-a';
"; then
  echo "ERROR: audit UPDATE unexpectedly succeeded" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
  DELETE FROM aegis_authority.agent_audit_events WHERE event_id = 'event-a';
"; then
  echo "ERROR: audit DELETE unexpectedly succeeded" >&2
  exit 1
fi

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align --command="
  SELECT
    (SELECT count(*) FROM aegis_authority.agents WHERE tenant_id='tenant-a' AND agent_id='agent-a') = 1
    AND (SELECT count(*) FROM aegis_authority.agent_invocation_bindings WHERE binding_id='binding-a') = 1
    AND (SELECT count(*) FROM aegis_authority.tool_grants WHERE grant_id='grant-a') = 1
    AND (SELECT count(*) FROM aegis_authority.agent_audit_events WHERE event_id='event-a' AND reason_code='test_smoke') = 1;
" | grep -qx t

# Durable intent: persist an exact semantic digest and scoped idempotency key.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.tool_execution_intents (
 tenant_id, execution_id, agent_id, grant_id, grant_version,
 principal_type, principal_subject_id, operation_id, idempotency_key,
 request_digest, intent, status, lease_owner, lease_expires_at, fencing_token
) VALUES (
 'tenant-a', '00000000-0000-4000-8000-000000000001', 'agent-a', 'grant-a', 1,
 'human', 'human:operator-a', 'list', 'smoke-idempotency-key-0001',
 decode(repeat('ab', 32), 'hex'), '{"resource":"app:crm"}'::jsonb,
 'leased', 'worker-a', clock_timestamp() + interval '30 seconds', 1
);

INSERT INTO aegis_authority.tool_execution_lease_events (
 event_id, tenant_id, execution_id, fencing_token, lease_owner, event_type
) VALUES (
 '00000000-0000-4000-8000-000000000002',
 'tenant-a', '00000000-0000-4000-8000-000000000001', 1, 'worker-a', 'acquired'
);

-- A stale fencing token must not update the current lease.
DO $$
DECLARE changed integer;
BEGIN
 UPDATE aegis_authority.tool_execution_intents
 SET updated_at = clock_timestamp()
 WHERE tenant_id = 'tenant-a'
   AND execution_id = '00000000-0000-4000-8000-000000000001'
   AND fencing_token = 0;
 GET DIAGNOSTICS changed = ROW_COUNT;
 IF changed <> 0 THEN RAISE EXCEPTION 'stale fencing token unexpectedly updated execution'; END IF;
END;
$$;

-- The idempotency uniqueness scope must reject a duplicate key even with a new execution ID.
DO $$
BEGIN
 BEGIN
  INSERT INTO aegis_authority.tool_execution_intents (
   tenant_id, execution_id, agent_id, grant_id, grant_version,
   principal_type, principal_subject_id, operation_id, idempotency_key,
   request_digest, intent, status
  ) VALUES (
   'tenant-a', '00000000-0000-4000-8000-000000000003', 'agent-a', 'grant-a', 1,
   'human', 'human:operator-a', 'list', 'smoke-idempotency-key-0001',
   decode(repeat('cd', 32), 'hex'), '{"resource":"app:crm"}'::jsonb, 'pending'
  );
  RAISE EXCEPTION 'duplicate idempotency key unexpectedly succeeded';
 EXCEPTION WHEN unique_violation THEN
  NULL;
 END;
END;
$$;

-- Lease event history must remain append-only.
DO $$
BEGIN
 BEGIN
  UPDATE aegis_authority.tool_execution_lease_events
  SET event_type = 'fenced'
  WHERE event_id = '00000000-0000-4000-8000-000000000002';
  RAISE EXCEPTION 'lease event UPDATE unexpectedly succeeded';
 EXCEPTION WHEN raise_exception THEN
  IF SQLERRM <> 'execution lease events are append-only' THEN RAISE; END IF;
 END;
END;
$$;
SQL


# Provider attempt ledger: persist test-mode identity before any external call.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.tool_provider_attempts (
 tenant_id, execution_id, provider, environment, provider_account_scope,
 api_version, endpoint, provider_idempotency_key, request_digest,
 first_dispatch_at, retry_deadline, provider_reference, status
) VALUES (
 'tenant-a', '00000000-0000-4000-8000-000000000001', 'stripe', 'test',
 'acct_test_scope_a', '2025-10-29.clover', '/v1/payment_intents',
 'aegis-stripe-test-idempotency-0001', decode(repeat('ef', 32), 'hex'),
 clock_timestamp(), clock_timestamp() + interval '23 hours',
 NULL, 'dispatching'
);

INSERT INTO aegis_authority.tool_provider_observations (
 observation_id, tenant_id, execution_id, provider, observation_type,
 provider_reference, provider_request_id, provider_event_id, provider_status,
 evidence_digest
) VALUES (
 '00000000-0000-4000-8000-000000000004',
 'tenant-a', '00000000-0000-4000-8000-000000000001', 'stripe', 'webhook',
 'pi_test123', 'req_test123', 'evt_test123', 'processing',
 decode(repeat('12', 32), 'hex')
);
SQL

# Provider attempt and evidence rows inherit the same fail-closed tenant boundary.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 1
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT count(*) FROM aegis_authority.tool_provider_attempts
 WHERE execution_id = '00000000-0000-4000-8000-000000000001';
ROLLBACK;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.tool_provider_attempts
 WHERE execution_id = '00000000-0000-4000-8000-000000000001';
ROLLBACK;
SQL

# A second valid execution isolates provider-key uniqueness from the execution FK.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.tool_execution_intents (
 tenant_id, execution_id, agent_id, grant_id, grant_version,
 principal_type, principal_subject_id, operation_id, idempotency_key,
 request_digest, intent, status
) VALUES (
 'tenant-a', '00000000-0000-4000-8000-000000000005', 'agent-a', 'grant-a', 1,
 'human', 'human:operator-a', 'list', 'smoke-idempotency-key-0002',
 decode(repeat('cd', 32), 'hex'), '{"resource":"app:crm"}'::jsonb, 'pending'
);
SQL

# Provider idempotency key uniqueness is scoped to tenant/provider/environment/account.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.tool_provider_attempts (
 tenant_id, execution_id, provider, environment, provider_account_scope,
 api_version, endpoint, provider_idempotency_key, request_digest,
 retry_deadline, status
) VALUES (
 'tenant-a', '00000000-0000-4000-8000-000000000005', 'stripe', 'test',
 'acct_test_scope_a', '2025-10-29.clover', '/v1/payment_intents',
 'aegis-stripe-test-idempotency-0001', decode(repeat('34', 32), 'hex'),
 clock_timestamp() + interval '23 hours', 'prepared'
);
SQL
then
  echo "ERROR: duplicate provider idempotency key unexpectedly succeeded" >&2
  exit 1
fi

# A provider webhook event can be recorded only once within its tenant/provider scope.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.tool_provider_observations (
 observation_id, tenant_id, execution_id, provider, observation_type,
 provider_event_id, evidence_digest
) VALUES (
 '00000000-0000-4000-8000-000000000006',
 'tenant-a', '00000000-0000-4000-8000-000000000001', 'stripe', 'webhook',
 'evt_test123', decode(repeat('56', 32), 'hex')
);
SQL
then
  echo "ERROR: duplicate provider event unexpectedly succeeded" >&2
  exit 1
fi

# Provider observations are append-only.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.tool_provider_observations
 SET provider_status = 'succeeded'
 WHERE provider_event_id = 'evt_test123';
"; then
  echo "ERROR: provider observation UPDATE unexpectedly succeeded" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 DELETE FROM aegis_authority.tool_provider_observations
 WHERE provider_event_id = 'evt_test123';
"; then
  echo "ERROR: provider observation DELETE unexpectedly succeeded" >&2
  exit 1
fi

echo "PostgreSQL migrations 0001-0008, model-policy registry lifecycle, immutable verifier profile lifecycle, workload identity lifecycle, durable execution, tenant isolation, provider idempotency, and append-only evidence smoke checks passed."
