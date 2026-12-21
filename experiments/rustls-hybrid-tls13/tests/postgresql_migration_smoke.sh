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

# Exercise RLS as a non-owner role; table owners/superusers bypass RLS unless FORCE is set,
# so this explicitly switches to a least-privilege role.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE aegis_tenant_test NOLOGIN;
GRANT USAGE ON SCHEMA aegis_authority TO aegis_tenant_test;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA aegis_authority TO aegis_tenant_test;
SQL

ORCHESTRATION_AUDIT_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0011_orchestration_audit_persistence.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$ORCHESTRATION_AUDIT_MIGRATION"
DISPATCH_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0012_connector_dispatch_idempotency_revocation.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$DISPATCH_MIGRATION"
APPROVAL_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0013_durable_connector_approvals.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$APPROVAL_MIGRATION"
OUTBOX_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0014_connector_dispatch_outbox_leases.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$OUTBOX_MIGRATION"
TENANT_AUTHORITY_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0015_tenant_membership_authority.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$TENANT_AUTHORITY_MIGRATION"
TENANT_AUTHORITY_CONTRACT="${ROOT_DIR}/experiments/rustls-hybrid-tls13/tests/tenant_authority_schema_contract.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$TENANT_AUTHORITY_CONTRACT"

AUDIT_RETENTION_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0016_orchestration_audit_retention_and_legal_holds.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$AUDIT_RETENTION_MIGRATION"

AUDIT_HASH_CHAIN_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0017_orchestration_audit_hash_chain.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$AUDIT_HASH_CHAIN_MIGRATION"

OIDC_LOGIN_TX_MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0018_oidc_login_transactions.sql"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$OIDC_LOGIN_TX_MIGRATION"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT EXECUTE ON FUNCTION aegis_authority.store_oidc_login_transaction(bytea, bytea, bytea, integer) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.consume_oidc_login_transaction(bytea, bytea) TO aegis_tenant_test;
SQL

# OIDC transaction storage: browser binding, expiry bounds, and single-use callback.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SELECT aegis_authority.store_oidc_login_transaction(
  digest('oidc-state-basic', 'sha256'),
  digest('oidc-browser-a', 'sha256'),
  decode('aabbccdd', 'hex'), 300
);
COMMIT;
SQL

# A different browser binding cannot consume the transaction.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
SET ROLE aegis_tenant_test;
SELECT count(*) FROM aegis_authority.consume_oidc_login_transaction(
  digest('oidc-state-basic', 'sha256'), digest('oidc-browser-b', 'sha256')
);
SQL

# Correct browser consumes once; replay returns no payload.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx aabbccdd
SET ROLE aegis_tenant_test;
SELECT encode(encrypted_payload, 'hex')
  FROM aegis_authority.consume_oidc_login_transaction(
    digest('oidc-state-basic', 'sha256'), digest('oidc-browser-a', 'sha256')
  );
SQL
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
SET ROLE aegis_tenant_test;
SELECT count(*) FROM aegis_authority.consume_oidc_login_transaction(
  digest('oidc-state-basic', 'sha256'), digest('oidc-browser-a', 'sha256')
);
SQL

# Concurrent callbacks: exactly one session receives the encrypted payload.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET ROLE aegis_tenant_test;
SELECT aegis_authority.store_oidc_login_transaction(
  digest('oidc-state-race', 'sha256'),
  digest('oidc-browser-race', 'sha256'),
  decode('11223344', 'hex'), 300
);
SQL
oidc_first="$(mktemp)"
oidc_second="$(mktemp)"
trap 'rm -f "$oidc_first" "$oidc_second"' EXIT
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' >"$oidc_first" &
SET ROLE aegis_tenant_test;
SELECT CASE WHEN count(*) = 1 THEN 'consumed' ELSE 'rejected' END
  FROM aegis_authority.consume_oidc_login_transaction(
    digest('oidc-state-race', 'sha256'), digest('oidc-browser-race', 'sha256')
  );
SQL
oidc_first_pid=$!
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' >"$oidc_second" &
SET ROLE aegis_tenant_test;
SELECT CASE WHEN count(*) = 1 THEN 'consumed' ELSE 'rejected' END
  FROM aegis_authority.consume_oidc_login_transaction(
    digest('oidc-state-race', 'sha256'), digest('oidc-browser-race', 'sha256')
  );
SQL
oidc_second_pid=$!
wait "$oidc_first_pid"
wait "$oidc_second_pid"
oidc_consumed="$(( $(grep -c '^consumed
# Hash-chain append, verification, tamper detection, gap detection and concurrency ordering.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT EXECUTE ON FUNCTION aegis_authority.append_orchestration_audit_event(uuid, text, text, text, text, text, text, text) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.verify_orchestration_audit_stream(text, text, text) TO aegis_tenant_test;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000101', 'tenant-a', 'hash-chain-flow', '1',
 'workflow_planned', NULL, session_user, 'hash-chain-key-1'
);
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000102', 'tenant-a', 'hash-chain-flow', '1',
 'approval_requested', 'step-a', session_user, 'hash-chain-key-2'
);
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000103', 'tenant-a', 'hash-chain-flow', '1',
 'dry_run_completed', NULL, session_user, 'hash-chain-key-3'
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx t
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.verify_orchestration_audit_stream('tenant-a', 'hash-chain-flow', '1');
ROLLBACK;
SQL

# Simulate a privileged storage alteration; the verifier must detect it.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx f
BEGIN;
ALTER TABLE aegis_authority.orchestration_audit_events DISABLE TRIGGER orchestration_audit_events_no_update_delete;
UPDATE aegis_authority.orchestration_audit_events
   SET actor_id = 'tampered-actor'
 WHERE tenant_id = 'tenant-a' AND workflow_id = 'hash-chain-flow'
   AND workflow_version = '1' AND sequence = 2;
ALTER TABLE aegis_authority.orchestration_audit_events ENABLE TRIGGER orchestration_audit_events_no_update_delete;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.verify_orchestration_audit_stream('tenant-a', 'hash-chain-flow', '1');
ROLLBACK;
SQL

# Missing and reordered sequence positions must fail verification.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx f
BEGIN;
ALTER TABLE aegis_authority.orchestration_audit_events DISABLE TRIGGER orchestration_audit_events_no_update_delete;
DELETE FROM aegis_authority.orchestration_audit_events
 WHERE tenant_id = 'tenant-a' AND workflow_id = 'hash-chain-flow'
   AND workflow_version = '1' AND sequence = 2;
ALTER TABLE aegis_authority.orchestration_audit_events ENABLE TRIGGER orchestration_audit_events_no_update_delete;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.verify_orchestration_audit_stream('tenant-a', 'hash-chain-flow', '1');
ROLLBACK;
SQL

# Two concurrent appenders must serialize and produce a valid contiguous chain.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL' &
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000104', 'tenant-a', 'hash-chain-race', '1',
 'workflow_planned', NULL, session_user, 'hash-chain-race-1'
);
SELECT pg_sleep(2);
COMMIT;
SQL
hash_first_pid=$!
sleep 0.2
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL' &
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000105', 'tenant-a', 'hash-chain-race', '1',
 'dry_run_completed', NULL, session_user, 'hash-chain-race-2'
);
COMMIT;
SQL
hash_second_pid=$!
wait "$hash_first_pid"
wait "$hash_second_pid"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx t
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.verify_orchestration_audit_stream('tenant-a', 'hash-chain-race', '1');
ROLLBACK;
SQL

# The baseline is exactly one year; shorter policies are rejected.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '1 year'
SELECT minimum_retention::text
  FROM aegis_authority.orchestration_audit_retention_policy
 WHERE singleton;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
UPDATE aegis_authority.orchestration_audit_retention_policy
   SET minimum_retention = interval '6 months'
 WHERE singleton;
SQL
then
  echo "ERROR: audit retention policy accepted less than one year" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 TRUNCATE aegis_authority.orchestration_audit_events;
"; then
  echo "ERROR: orchestration audit events could be truncated" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 TRUNCATE aegis_authority.orchestration_audit_streams;
"; then
  echo "ERROR: orchestration audit streams could be truncated" >&2
  exit 1
fi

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

echo "PostgreSQL migrations 0001-0007 and 0011, immutable verifier profile lifecycle and registry, workload identity lifecycle, durable execution, tenant isolation, provider idempotency, and append-only evidence smoke checks passed."

# Durable orchestration audit: database-assigned ordering, tenant isolation,
# per-stream idempotency, monotonic timestamps, and immutable event rows.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT SELECT ON aegis_authority.orchestration_audit_streams TO aegis_tenant_test;
GRANT SELECT ON aegis_authority.orchestration_audit_events TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.append_orchestration_audit_event(uuid, text, text, text, text, text, text, text) TO aegis_tenant_test;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
DO $$
DECLARE
    first_sequence bigint;
    second_sequence bigint;
BEGIN
    first_sequence := aegis_authority.append_orchestration_audit_event(
        '10000000-0000-4000-8000-000000000001', 'tenant-a', 'workflow-a', '1.0.0',
        'workflow_planned', NULL, 'human:operator-a', 'audit-key-001'
    );
    second_sequence := aegis_authority.append_orchestration_audit_event(
        '10000000-0000-4000-8000-000000000002', 'tenant-a', 'workflow-a', '1.0.0',
        'approval_requested', 'step-1',
        'human:operator-a', 'audit-key-002'
    );
    IF first_sequence <> 1 OR second_sequence <> 2 THEN
        RAISE EXCEPTION 'unexpected audit sequence values: %, %', first_sequence, second_sequence;
    END IF;
END;
$$;
COMMIT;
SQL

# Another tenant cannot see the stream or append to tenant A's workflow.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.orchestration_audit_events
 WHERE workflow_id = 'workflow-a';
ROLLBACK;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT aegis_authority.append_orchestration_audit_event(
 '10000000-0000-4000-8000-000000000003', 'tenant-a', 'workflow-a', '1.0.0',
 'dry_run_completed', NULL,
 'human:operator-b', 'audit-key-003'
);
COMMIT;
SQL
then
  echo "ERROR: orchestration audit append crossed tenant boundary" >&2
  exit 1
fi

# Duplicate idempotency keys must fail; timestamps are assigned by the database.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.append_orchestration_audit_event(
 '10000000-0000-4000-8000-000000000004', 'tenant-a', 'workflow-a', '1.0.0',
 'dry_run_completed', NULL,
 'human:operator-a', 'audit-key-001'
);
COMMIT;
SQL
then
  echo "ERROR: duplicate orchestration audit idempotency key unexpectedly succeeded" >&2
  exit 1
fi


if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.orchestration_audit_events
 SET actor_id = 'tampered'
 WHERE event_id = '10000000-0000-4000-8000-000000000001';
"; then
  echo "ERROR: orchestration audit UPDATE unexpectedly succeeded" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 DELETE FROM aegis_authority.orchestration_audit_events
 WHERE event_id = '10000000-0000-4000-8000-000000000001';
"; then
  echo "ERROR: orchestration audit DELETE unexpectedly succeeded" >&2
  exit 1
fi

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align --command="
 SELECT
   (SELECT last_sequence FROM aegis_authority.orchestration_audit_streams
     WHERE tenant_id='tenant-a' AND workflow_id='workflow-a' AND workflow_version='1.0.0') = 2
   AND (SELECT count(*) FROM aegis_authority.orchestration_audit_events
     WHERE tenant_id='tenant-a' AND workflow_id='workflow-a' AND workflow_version='1.0.0') = 2
   AND (SELECT min(recorded_at) < max(recorded_at) FROM aegis_authority.orchestration_audit_events
     WHERE tenant_id='tenant-a' AND workflow_id='workflow-a' AND workflow_version='1.0.0');
" | grep -qx t

echo "Durable tenant-scoped orchestration audit persistence checks passed."

# A legal hold protects the exact workflow stream; release requires an actor and reason.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.orchestration_audit_legal_holds (
  hold_id, tenant_id, workflow_id, workflow_version, reason, placed_by
) VALUES (
  '20000000-0000-4000-8000-000000000001', 'tenant-a', 'workflow-a', '1.0.0',
  'F-04 retention smoke legal hold', 'human:security-admin'
);
UPDATE aegis_authority.orchestration_audit_legal_holds
   SET released_by = 'human:security-admin',
       released_at = clock_timestamp(),
       release_reason = 'F-04 retention smoke completed'
 WHERE hold_id = '20000000-0000-4000-8000-000000000001';
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 DELETE FROM aegis_authority.orchestration_audit_legal_holds
 WHERE hold_id = '20000000-0000-4000-8000-000000000001';
"; then
  echo "ERROR: released legal hold was deletable" >&2
  exit 1
fi



# Durable connector dispatch: tenant isolation, idempotent replay, digest conflict,
# and revocation/dispatch serialization boundary.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT SELECT ON aegis_authority.connector_dispatch_intents TO aegis_tenant_test;
GRANT SELECT ON aegis_authority.connector_dispatch_revocations TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.record_connector_dispatch_intent(text, text, text, text, text, text, text, text, text, bytea) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.revoke_connector_dispatch_scope(text, text, text, text, text, text, text) TO aegis_tenant_test;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx created
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'dispatch-exec-1', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'dispatch-key-1', decode(repeat('ab', 32), 'hex')
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx replayed
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'dispatch-exec-retry', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'dispatch-key-1', decode(repeat('ab', 32), 'hex')
);
COMMIT;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'dispatch-exec-conflict', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'dispatch-key-1', decode(repeat('cd', 32), 'hex')
);
COMMIT;
SQL
then
  echo "ERROR: connector dispatch idempotency key accepted a different request digest" >&2
  exit 1
fi

# Revocation is durable and blocks any subsequent intent for the exact step scope.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.revoke_connector_dispatch_scope(
 'tenant-a', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'human:security-admin', 'approval revoked by security review', 'revoke-key-1'
);
COMMIT;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'dispatch-exec-after-revoke', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'dispatch-key-after-revoke', decode(repeat('ef', 32), 'hex')
);
COMMIT;
SQL
then
  echo "ERROR: revoked connector dispatch scope unexpectedly accepted a new intent" >&2
  exit 1
fi

# Tenant B cannot see tenant A's dispatch intent or revocation.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.connector_dispatch_intents
 WHERE execution_id = 'dispatch-exec-1';
ROLLBACK;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.connector_dispatch_revocations
 WHERE workflow_id = 'workflow-dispatch-a';
ROLLBACK;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'cross-tenant-exec', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'cross-tenant-key', decode(repeat('ab', 32), 'hex')
);
COMMIT;
SQL
then
  echo "ERROR: connector dispatch function accepted mismatched tenant context" >&2
  exit 1
fi

# Runtime role receives no direct write privileges on dispatch/revocation tables.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'f|f|f|f'
SELECT
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_intents', 'INSERT'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_intents', 'UPDATE'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_revocations', 'INSERT'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_revocations', 'DELETE');
SQL

echo "Durable tenant-scoped connector dispatch idempotency and revocation checks passed."


# Durable human approvals: request idempotency, terminal decisions, self-approval
# prevention, tenant isolation, and approval-gated dispatch-intent creation.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT SELECT ON aegis_authority.connector_approval_requests TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.create_connector_approval_request(text, text, text, text, text, text) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.record_connector_approval_decision(text, text, text, text, text, text, text, text) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.record_approved_connector_dispatch_intent(text, text, text, text, text, text, text, text, text, bytea) TO aegis_tenant_test;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx created
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.create_connector_approval_request(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:requester-a', 'approval-request-key-1'
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx replayed
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.create_connector_approval_request(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:requester-a', 'approval-request-key-1'
);
COMMIT;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:requester-a', 'approved', 'self approval attempt', 'approval-decision-self'
);
COMMIT;
SQL
then
  echo "ERROR: connector approval accepted requester self-approval" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:forged-reviewer', 'approved', 'forged actor test', 'approval-decision-forged'
);
COMMIT;
SQL
then
  echo "ERROR: approval accepted a caller-supplied actor different from the authenticated database principal" >&2
  exit 1
fi

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx recorded
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 session_user, 'approved', 'Reviewed and approved exact step.', 'approval-decision-key-1'
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx replayed
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 session_user, 'approved', 'Reviewed and approved exact step.', 'approval-decision-key-1'
);
COMMIT;
SQL

# An approved, exact-step record is required before a dispatch intent can be created.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx created
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_approved_connector_dispatch_intent(
 'tenant-a', 'approved-dispatch-exec-1', 'workflow-approval-a', '1.0.0',
 'step-approve', 'ticket_draft', session_user, 'approval-decision-key-1',
 'approved-dispatch-key-1', decode(repeat('12', 32), 'hex')
);
COMMIT;
SQL

# A different approver or approval idempotency key cannot borrow the approval.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_approved_connector_dispatch_intent(
 'tenant-a', 'forged-approved-dispatch', 'workflow-approval-a', '1.0.0',
 'step-approve', 'ticket_draft', 'human:other-reviewer', 'approval-decision-key-1',
 'forged-dispatch-key', decode(repeat('34', 32), 'hex')
);
COMMIT;
SQL
then
  echo "ERROR: dispatch accepted mismatched approver identity" >&2
  exit 1
fi

# A tenant-B session cannot read tenant-A approval metadata or decide its request.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.connector_approval_requests
 WHERE workflow_id = 'workflow-approval-a';
ROLLBACK;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:reviewer-b', 'approved', 'cross tenant attempt', 'cross-tenant-approval'
);
COMMIT;
SQL
then
  echo "ERROR: approval decision accepted mismatched tenant context" >&2
  exit 1
fi

# Runtime roles cannot write approval rows directly.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'f|f|f'
SELECT
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_approval_requests', 'INSERT'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_approval_requests', 'UPDATE'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_approval_requests', 'DELETE');
SQL

echo "Durable connector approval and approval-gated dispatch checks passed."


# Durable outbox and fenced worker lease: enqueue only through approved dispatch,
# reclaim expired lease with a new generation/token, reject stale completion.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT EXECUTE ON FUNCTION aegis_authority.enqueue_approved_connector_dispatch(text, text, text, text, text, text, text, text, text, bytea) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.claim_connector_dispatch_outbox(text, text, integer) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.complete_connector_dispatch_outbox(text, text, uuid, bigint) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.retry_connector_dispatch_outbox(text, text, uuid, bigint, text, integer) TO aegis_tenant_test;
GRANT SELECT ON aegis_authority.connector_dispatch_outbox TO aegis_tenant_test;
SQL

# The outbox is writable only through its SECURITY DEFINER contract functions.
# Runtime workers must not be able to bypass approval, tenant checks, or lease fencing.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'f|f|f|f'
SELECT
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_outbox', 'INSERT'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_outbox', 'UPDATE'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_outbox', 'DELETE'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_outbox', 'TRUNCATE');
SQL


if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT * FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', 'forged-worker', 30);
COMMIT;
SQL
then
  echo "ERROR: outbox accepted a caller-supplied worker identity different from the authenticated database principal" >&2
  exit 1
fi

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.enqueue_approved_connector_dispatch(
 'tenant-a', 'outbox-exec-1', 'workflow-approval-a', '1.0.0',
 'step-approve', 'ticket_draft', session_user, 'approval-decision-key-1',
 'outbox-dispatch-key-1', decode(repeat('56', 32), 'hex')
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
DO $$
DECLARE
  first_claim record;
  second_claim record;
  stale_rejected boolean := false;
  result text;
BEGIN
  SELECT * INTO first_claim
    FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', session_user, 5);
  IF first_claim.execution_id <> 'outbox-exec-1' OR first_claim.lease_generation <> 1 THEN
    RAISE EXCEPTION 'unexpected first outbox claim';
  END IF;

  PERFORM pg_sleep(6);

  SELECT * INTO second_claim
    FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', session_user, 30);
  IF second_claim.execution_id <> 'outbox-exec-1'
     OR second_claim.lease_generation <> 2
     OR second_claim.lease_token = first_claim.lease_token THEN
    RAISE EXCEPTION 'expired lease was not safely fenced on reclaim';
  END IF;

  BEGIN
    PERFORM aegis_authority.complete_connector_dispatch_outbox(
      'tenant-a', 'outbox-exec-1', first_claim.lease_token, first_claim.lease_generation
    );
  EXCEPTION WHEN OTHERS THEN
    stale_rejected := true;
  END;
  IF NOT stale_rejected THEN RAISE EXCEPTION 'stale worker lease unexpectedly completed'; END IF;

  result := aegis_authority.complete_connector_dispatch_outbox(
    'tenant-a', 'outbox-exec-1', second_claim.lease_token, second_claim.lease_generation
  );
  IF result <> 'completed' THEN RAISE EXCEPTION 'current lease completion failed'; END IF;
  result := aegis_authority.complete_connector_dispatch_outbox(
    'tenant-a', 'outbox-exec-1', second_claim.lease_token, second_claim.lease_generation
  );
  IF result <> 'replayed' THEN RAISE EXCEPTION 'completion replay was not idempotent'; END IF;
END;
$$;
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.connector_dispatch_outbox
 WHERE execution_id = 'outbox-exec-1';
ROLLBACK;
SQL

echo "Durable connector dispatch outbox and fenced worker lease checks passed."

# Two independent PostgreSQL sessions contend for one pending outbox row.
# The first transaction holds the row lock; SKIP LOCKED must prevent the
# second worker from claiming the same execution concurrently.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.enqueue_approved_connector_dispatch(
 'tenant-a', 'outbox-exec-race', 'workflow-approval-a', '1.0.0',
 'step-approve', 'ticket_draft', session_user, 'approval-decision-key-1',
 'outbox-dispatch-race-key', decode(repeat('57', 32), 'hex')
);
COMMIT;
SQL

race_first="$(mktemp)"
race_second="$(mktemp)"
trap 'rm -f "$race_first" "$race_second"' EXIT
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' >"$race_first" &
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT execution_id
  FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', session_user, 30);
SELECT pg_sleep(3);
COMMIT;
SQL
first_pid=$!
sleep 0.5
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' >"$race_second" &
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT execution_id
  FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', session_user, 30);
COMMIT;
SQL
second_pid=$!
wait "$first_pid"
wait "$second_pid"
grep -qx 'outbox-exec-race' "$race_first"
if grep -qx 'outbox-exec-race' "$race_second"; then
  echo "ERROR: competing worker claimed the same row while the first worker held its lease lock" >&2
  cat "$race_second" >&2
  exit 1
fi
rm -f "$race_first" "$race_second"
trap - EXIT
echo "Concurrent connector outbox claim contention check passed."
 "$oidc_first" || true) + $(grep -c '^consumed
# Hash-chain append, verification, tamper detection, gap detection and concurrency ordering.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT EXECUTE ON FUNCTION aegis_authority.append_orchestration_audit_event(uuid, text, text, text, text, text, text, text) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.verify_orchestration_audit_stream(text, text, text) TO aegis_tenant_test;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000101', 'tenant-a', 'hash-chain-flow', '1',
 'workflow_planned', NULL, session_user, 'hash-chain-key-1'
);
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000102', 'tenant-a', 'hash-chain-flow', '1',
 'approval_requested', 'step-a', session_user, 'hash-chain-key-2'
);
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000103', 'tenant-a', 'hash-chain-flow', '1',
 'dry_run_completed', NULL, session_user, 'hash-chain-key-3'
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx t
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.verify_orchestration_audit_stream('tenant-a', 'hash-chain-flow', '1');
ROLLBACK;
SQL

# Simulate a privileged storage alteration; the verifier must detect it.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx f
BEGIN;
ALTER TABLE aegis_authority.orchestration_audit_events DISABLE TRIGGER orchestration_audit_events_no_update_delete;
UPDATE aegis_authority.orchestration_audit_events
   SET actor_id = 'tampered-actor'
 WHERE tenant_id = 'tenant-a' AND workflow_id = 'hash-chain-flow'
   AND workflow_version = '1' AND sequence = 2;
ALTER TABLE aegis_authority.orchestration_audit_events ENABLE TRIGGER orchestration_audit_events_no_update_delete;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.verify_orchestration_audit_stream('tenant-a', 'hash-chain-flow', '1');
ROLLBACK;
SQL

# Missing and reordered sequence positions must fail verification.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx f
BEGIN;
ALTER TABLE aegis_authority.orchestration_audit_events DISABLE TRIGGER orchestration_audit_events_no_update_delete;
DELETE FROM aegis_authority.orchestration_audit_events
 WHERE tenant_id = 'tenant-a' AND workflow_id = 'hash-chain-flow'
   AND workflow_version = '1' AND sequence = 2;
ALTER TABLE aegis_authority.orchestration_audit_events ENABLE TRIGGER orchestration_audit_events_no_update_delete;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.verify_orchestration_audit_stream('tenant-a', 'hash-chain-flow', '1');
ROLLBACK;
SQL

# Two concurrent appenders must serialize and produce a valid contiguous chain.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL' &
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000104', 'tenant-a', 'hash-chain-race', '1',
 'workflow_planned', NULL, session_user, 'hash-chain-race-1'
);
SELECT pg_sleep(2);
COMMIT;
SQL
hash_first_pid=$!
sleep 0.2
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL' &
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000105', 'tenant-a', 'hash-chain-race', '1',
 'dry_run_completed', NULL, session_user, 'hash-chain-race-2'
);
COMMIT;
SQL
hash_second_pid=$!
wait "$hash_first_pid"
wait "$hash_second_pid"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx t
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.verify_orchestration_audit_stream('tenant-a', 'hash-chain-race', '1');
ROLLBACK;
SQL

# The baseline is exactly one year; shorter policies are rejected.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '1 year'
SELECT minimum_retention::text
  FROM aegis_authority.orchestration_audit_retention_policy
 WHERE singleton;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
UPDATE aegis_authority.orchestration_audit_retention_policy
   SET minimum_retention = interval '6 months'
 WHERE singleton;
SQL
then
  echo "ERROR: audit retention policy accepted less than one year" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 TRUNCATE aegis_authority.orchestration_audit_events;
"; then
  echo "ERROR: orchestration audit events could be truncated" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 TRUNCATE aegis_authority.orchestration_audit_streams;
"; then
  echo "ERROR: orchestration audit streams could be truncated" >&2
  exit 1
fi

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

echo "PostgreSQL migrations 0001-0007 and 0011, immutable verifier profile lifecycle and registry, workload identity lifecycle, durable execution, tenant isolation, provider idempotency, and append-only evidence smoke checks passed."

# Durable orchestration audit: database-assigned ordering, tenant isolation,
# per-stream idempotency, monotonic timestamps, and immutable event rows.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT SELECT ON aegis_authority.orchestration_audit_streams TO aegis_tenant_test;
GRANT SELECT ON aegis_authority.orchestration_audit_events TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.append_orchestration_audit_event(uuid, text, text, text, text, text, text, text) TO aegis_tenant_test;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
DO $$
DECLARE
    first_sequence bigint;
    second_sequence bigint;
BEGIN
    first_sequence := aegis_authority.append_orchestration_audit_event(
        '10000000-0000-4000-8000-000000000001', 'tenant-a', 'workflow-a', '1.0.0',
        'workflow_planned', NULL, 'human:operator-a', 'audit-key-001'
    );
    second_sequence := aegis_authority.append_orchestration_audit_event(
        '10000000-0000-4000-8000-000000000002', 'tenant-a', 'workflow-a', '1.0.0',
        'approval_requested', 'step-1',
        'human:operator-a', 'audit-key-002'
    );
    IF first_sequence <> 1 OR second_sequence <> 2 THEN
        RAISE EXCEPTION 'unexpected audit sequence values: %, %', first_sequence, second_sequence;
    END IF;
END;
$$;
COMMIT;
SQL

# Another tenant cannot see the stream or append to tenant A's workflow.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.orchestration_audit_events
 WHERE workflow_id = 'workflow-a';
ROLLBACK;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT aegis_authority.append_orchestration_audit_event(
 '10000000-0000-4000-8000-000000000003', 'tenant-a', 'workflow-a', '1.0.0',
 'dry_run_completed', NULL,
 'human:operator-b', 'audit-key-003'
);
COMMIT;
SQL
then
  echo "ERROR: orchestration audit append crossed tenant boundary" >&2
  exit 1
fi

# Duplicate idempotency keys must fail; timestamps are assigned by the database.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.append_orchestration_audit_event(
 '10000000-0000-4000-8000-000000000004', 'tenant-a', 'workflow-a', '1.0.0',
 'dry_run_completed', NULL,
 'human:operator-a', 'audit-key-001'
);
COMMIT;
SQL
then
  echo "ERROR: duplicate orchestration audit idempotency key unexpectedly succeeded" >&2
  exit 1
fi


if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.orchestration_audit_events
 SET actor_id = 'tampered'
 WHERE event_id = '10000000-0000-4000-8000-000000000001';
"; then
  echo "ERROR: orchestration audit UPDATE unexpectedly succeeded" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 DELETE FROM aegis_authority.orchestration_audit_events
 WHERE event_id = '10000000-0000-4000-8000-000000000001';
"; then
  echo "ERROR: orchestration audit DELETE unexpectedly succeeded" >&2
  exit 1
fi

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align --command="
 SELECT
   (SELECT last_sequence FROM aegis_authority.orchestration_audit_streams
     WHERE tenant_id='tenant-a' AND workflow_id='workflow-a' AND workflow_version='1.0.0') = 2
   AND (SELECT count(*) FROM aegis_authority.orchestration_audit_events
     WHERE tenant_id='tenant-a' AND workflow_id='workflow-a' AND workflow_version='1.0.0') = 2
   AND (SELECT min(recorded_at) < max(recorded_at) FROM aegis_authority.orchestration_audit_events
     WHERE tenant_id='tenant-a' AND workflow_id='workflow-a' AND workflow_version='1.0.0');
" | grep -qx t

echo "Durable tenant-scoped orchestration audit persistence checks passed."

# A legal hold protects the exact workflow stream; release requires an actor and reason.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.orchestration_audit_legal_holds (
  hold_id, tenant_id, workflow_id, workflow_version, reason, placed_by
) VALUES (
  '20000000-0000-4000-8000-000000000001', 'tenant-a', 'workflow-a', '1.0.0',
  'F-04 retention smoke legal hold', 'human:security-admin'
);
UPDATE aegis_authority.orchestration_audit_legal_holds
   SET released_by = 'human:security-admin',
       released_at = clock_timestamp(),
       release_reason = 'F-04 retention smoke completed'
 WHERE hold_id = '20000000-0000-4000-8000-000000000001';
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 DELETE FROM aegis_authority.orchestration_audit_legal_holds
 WHERE hold_id = '20000000-0000-4000-8000-000000000001';
"; then
  echo "ERROR: released legal hold was deletable" >&2
  exit 1
fi



# Durable connector dispatch: tenant isolation, idempotent replay, digest conflict,
# and revocation/dispatch serialization boundary.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT SELECT ON aegis_authority.connector_dispatch_intents TO aegis_tenant_test;
GRANT SELECT ON aegis_authority.connector_dispatch_revocations TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.record_connector_dispatch_intent(text, text, text, text, text, text, text, text, text, bytea) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.revoke_connector_dispatch_scope(text, text, text, text, text, text, text) TO aegis_tenant_test;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx created
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'dispatch-exec-1', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'dispatch-key-1', decode(repeat('ab', 32), 'hex')
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx replayed
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'dispatch-exec-retry', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'dispatch-key-1', decode(repeat('ab', 32), 'hex')
);
COMMIT;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'dispatch-exec-conflict', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'dispatch-key-1', decode(repeat('cd', 32), 'hex')
);
COMMIT;
SQL
then
  echo "ERROR: connector dispatch idempotency key accepted a different request digest" >&2
  exit 1
fi

# Revocation is durable and blocks any subsequent intent for the exact step scope.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.revoke_connector_dispatch_scope(
 'tenant-a', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'human:security-admin', 'approval revoked by security review', 'revoke-key-1'
);
COMMIT;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'dispatch-exec-after-revoke', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'dispatch-key-after-revoke', decode(repeat('ef', 32), 'hex')
);
COMMIT;
SQL
then
  echo "ERROR: revoked connector dispatch scope unexpectedly accepted a new intent" >&2
  exit 1
fi

# Tenant B cannot see tenant A's dispatch intent or revocation.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.connector_dispatch_intents
 WHERE execution_id = 'dispatch-exec-1';
ROLLBACK;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.connector_dispatch_revocations
 WHERE workflow_id = 'workflow-dispatch-a';
ROLLBACK;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'cross-tenant-exec', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'cross-tenant-key', decode(repeat('ab', 32), 'hex')
);
COMMIT;
SQL
then
  echo "ERROR: connector dispatch function accepted mismatched tenant context" >&2
  exit 1
fi

# Runtime role receives no direct write privileges on dispatch/revocation tables.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'f|f|f|f'
SELECT
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_intents', 'INSERT'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_intents', 'UPDATE'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_revocations', 'INSERT'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_revocations', 'DELETE');
SQL

echo "Durable tenant-scoped connector dispatch idempotency and revocation checks passed."


# Durable human approvals: request idempotency, terminal decisions, self-approval
# prevention, tenant isolation, and approval-gated dispatch-intent creation.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT SELECT ON aegis_authority.connector_approval_requests TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.create_connector_approval_request(text, text, text, text, text, text) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.record_connector_approval_decision(text, text, text, text, text, text, text, text) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.record_approved_connector_dispatch_intent(text, text, text, text, text, text, text, text, text, bytea) TO aegis_tenant_test;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx created
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.create_connector_approval_request(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:requester-a', 'approval-request-key-1'
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx replayed
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.create_connector_approval_request(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:requester-a', 'approval-request-key-1'
);
COMMIT;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:requester-a', 'approved', 'self approval attempt', 'approval-decision-self'
);
COMMIT;
SQL
then
  echo "ERROR: connector approval accepted requester self-approval" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:forged-reviewer', 'approved', 'forged actor test', 'approval-decision-forged'
);
COMMIT;
SQL
then
  echo "ERROR: approval accepted a caller-supplied actor different from the authenticated database principal" >&2
  exit 1
fi

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx recorded
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 session_user, 'approved', 'Reviewed and approved exact step.', 'approval-decision-key-1'
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx replayed
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 session_user, 'approved', 'Reviewed and approved exact step.', 'approval-decision-key-1'
);
COMMIT;
SQL

# An approved, exact-step record is required before a dispatch intent can be created.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx created
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_approved_connector_dispatch_intent(
 'tenant-a', 'approved-dispatch-exec-1', 'workflow-approval-a', '1.0.0',
 'step-approve', 'ticket_draft', session_user, 'approval-decision-key-1',
 'approved-dispatch-key-1', decode(repeat('12', 32), 'hex')
);
COMMIT;
SQL

# A different approver or approval idempotency key cannot borrow the approval.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_approved_connector_dispatch_intent(
 'tenant-a', 'forged-approved-dispatch', 'workflow-approval-a', '1.0.0',
 'step-approve', 'ticket_draft', 'human:other-reviewer', 'approval-decision-key-1',
 'forged-dispatch-key', decode(repeat('34', 32), 'hex')
);
COMMIT;
SQL
then
  echo "ERROR: dispatch accepted mismatched approver identity" >&2
  exit 1
fi

# A tenant-B session cannot read tenant-A approval metadata or decide its request.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.connector_approval_requests
 WHERE workflow_id = 'workflow-approval-a';
ROLLBACK;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:reviewer-b', 'approved', 'cross tenant attempt', 'cross-tenant-approval'
);
COMMIT;
SQL
then
  echo "ERROR: approval decision accepted mismatched tenant context" >&2
  exit 1
fi

# Runtime roles cannot write approval rows directly.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'f|f|f'
SELECT
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_approval_requests', 'INSERT'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_approval_requests', 'UPDATE'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_approval_requests', 'DELETE');
SQL

echo "Durable connector approval and approval-gated dispatch checks passed."


# Durable outbox and fenced worker lease: enqueue only through approved dispatch,
# reclaim expired lease with a new generation/token, reject stale completion.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT EXECUTE ON FUNCTION aegis_authority.enqueue_approved_connector_dispatch(text, text, text, text, text, text, text, text, text, bytea) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.claim_connector_dispatch_outbox(text, text, integer) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.complete_connector_dispatch_outbox(text, text, uuid, bigint) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.retry_connector_dispatch_outbox(text, text, uuid, bigint, text, integer) TO aegis_tenant_test;
GRANT SELECT ON aegis_authority.connector_dispatch_outbox TO aegis_tenant_test;
SQL

# The outbox is writable only through its SECURITY DEFINER contract functions.
# Runtime workers must not be able to bypass approval, tenant checks, or lease fencing.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'f|f|f|f'
SELECT
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_outbox', 'INSERT'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_outbox', 'UPDATE'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_outbox', 'DELETE'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_outbox', 'TRUNCATE');
SQL


if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT * FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', 'forged-worker', 30);
COMMIT;
SQL
then
  echo "ERROR: outbox accepted a caller-supplied worker identity different from the authenticated database principal" >&2
  exit 1
fi

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.enqueue_approved_connector_dispatch(
 'tenant-a', 'outbox-exec-1', 'workflow-approval-a', '1.0.0',
 'step-approve', 'ticket_draft', session_user, 'approval-decision-key-1',
 'outbox-dispatch-key-1', decode(repeat('56', 32), 'hex')
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
DO $$
DECLARE
  first_claim record;
  second_claim record;
  stale_rejected boolean := false;
  result text;
BEGIN
  SELECT * INTO first_claim
    FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', session_user, 5);
  IF first_claim.execution_id <> 'outbox-exec-1' OR first_claim.lease_generation <> 1 THEN
    RAISE EXCEPTION 'unexpected first outbox claim';
  END IF;

  PERFORM pg_sleep(6);

  SELECT * INTO second_claim
    FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', session_user, 30);
  IF second_claim.execution_id <> 'outbox-exec-1'
     OR second_claim.lease_generation <> 2
     OR second_claim.lease_token = first_claim.lease_token THEN
    RAISE EXCEPTION 'expired lease was not safely fenced on reclaim';
  END IF;

  BEGIN
    PERFORM aegis_authority.complete_connector_dispatch_outbox(
      'tenant-a', 'outbox-exec-1', first_claim.lease_token, first_claim.lease_generation
    );
  EXCEPTION WHEN OTHERS THEN
    stale_rejected := true;
  END;
  IF NOT stale_rejected THEN RAISE EXCEPTION 'stale worker lease unexpectedly completed'; END IF;

  result := aegis_authority.complete_connector_dispatch_outbox(
    'tenant-a', 'outbox-exec-1', second_claim.lease_token, second_claim.lease_generation
  );
  IF result <> 'completed' THEN RAISE EXCEPTION 'current lease completion failed'; END IF;
  result := aegis_authority.complete_connector_dispatch_outbox(
    'tenant-a', 'outbox-exec-1', second_claim.lease_token, second_claim.lease_generation
  );
  IF result <> 'replayed' THEN RAISE EXCEPTION 'completion replay was not idempotent'; END IF;
END;
$$;
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.connector_dispatch_outbox
 WHERE execution_id = 'outbox-exec-1';
ROLLBACK;
SQL

echo "Durable connector dispatch outbox and fenced worker lease checks passed."

# Two independent PostgreSQL sessions contend for one pending outbox row.
# The first transaction holds the row lock; SKIP LOCKED must prevent the
# second worker from claiming the same execution concurrently.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.enqueue_approved_connector_dispatch(
 'tenant-a', 'outbox-exec-race', 'workflow-approval-a', '1.0.0',
 'step-approve', 'ticket_draft', session_user, 'approval-decision-key-1',
 'outbox-dispatch-race-key', decode(repeat('57', 32), 'hex')
);
COMMIT;
SQL

race_first="$(mktemp)"
race_second="$(mktemp)"
trap 'rm -f "$race_first" "$race_second"' EXIT
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' >"$race_first" &
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT execution_id
  FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', session_user, 30);
SELECT pg_sleep(3);
COMMIT;
SQL
first_pid=$!
sleep 0.5
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' >"$race_second" &
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT execution_id
  FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', session_user, 30);
COMMIT;
SQL
second_pid=$!
wait "$first_pid"
wait "$second_pid"
grep -qx 'outbox-exec-race' "$race_first"
if grep -qx 'outbox-exec-race' "$race_second"; then
  echo "ERROR: competing worker claimed the same row while the first worker held its lease lock" >&2
  cat "$race_second" >&2
  exit 1
fi
rm -f "$race_first" "$race_second"
trap - EXIT
echo "Concurrent connector outbox claim contention check passed."
 "$oidc_second" || true) ))"
test "$oidc_consumed" -eq 1
rm -f "$oidc_first" "$oidc_second"
trap - EXIT
echo "OIDC transaction browser-binding, single-use, and concurrent callback checks passed."

# Hash-chain append, verification, tamper detection, gap detection and concurrency ordering.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT EXECUTE ON FUNCTION aegis_authority.append_orchestration_audit_event(uuid, text, text, text, text, text, text, text) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.verify_orchestration_audit_stream(text, text, text) TO aegis_tenant_test;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000101', 'tenant-a', 'hash-chain-flow', '1',
 'workflow_planned', NULL, session_user, 'hash-chain-key-1'
);
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000102', 'tenant-a', 'hash-chain-flow', '1',
 'approval_requested', 'step-a', session_user, 'hash-chain-key-2'
);
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000103', 'tenant-a', 'hash-chain-flow', '1',
 'dry_run_completed', NULL, session_user, 'hash-chain-key-3'
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx t
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.verify_orchestration_audit_stream('tenant-a', 'hash-chain-flow', '1');
ROLLBACK;
SQL

# Simulate a privileged storage alteration; the verifier must detect it.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx f
BEGIN;
ALTER TABLE aegis_authority.orchestration_audit_events DISABLE TRIGGER orchestration_audit_events_no_update_delete;
UPDATE aegis_authority.orchestration_audit_events
   SET actor_id = 'tampered-actor'
 WHERE tenant_id = 'tenant-a' AND workflow_id = 'hash-chain-flow'
   AND workflow_version = '1' AND sequence = 2;
ALTER TABLE aegis_authority.orchestration_audit_events ENABLE TRIGGER orchestration_audit_events_no_update_delete;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.verify_orchestration_audit_stream('tenant-a', 'hash-chain-flow', '1');
ROLLBACK;
SQL

# Missing and reordered sequence positions must fail verification.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx f
BEGIN;
ALTER TABLE aegis_authority.orchestration_audit_events DISABLE TRIGGER orchestration_audit_events_no_update_delete;
DELETE FROM aegis_authority.orchestration_audit_events
 WHERE tenant_id = 'tenant-a' AND workflow_id = 'hash-chain-flow'
   AND workflow_version = '1' AND sequence = 2;
ALTER TABLE aegis_authority.orchestration_audit_events ENABLE TRIGGER orchestration_audit_events_no_update_delete;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.verify_orchestration_audit_stream('tenant-a', 'hash-chain-flow', '1');
ROLLBACK;
SQL

# Two concurrent appenders must serialize and produce a valid contiguous chain.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL' &
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000104', 'tenant-a', 'hash-chain-race', '1',
 'workflow_planned', NULL, session_user, 'hash-chain-race-1'
);
SELECT pg_sleep(2);
COMMIT;
SQL
hash_first_pid=$!
sleep 0.2
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL' &
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.append_orchestration_audit_event(
 '00000000-0000-4000-8000-000000000105', 'tenant-a', 'hash-chain-race', '1',
 'dry_run_completed', NULL, session_user, 'hash-chain-race-2'
);
COMMIT;
SQL
hash_second_pid=$!
wait "$hash_first_pid"
wait "$hash_second_pid"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx t
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.verify_orchestration_audit_stream('tenant-a', 'hash-chain-race', '1');
ROLLBACK;
SQL

# The baseline is exactly one year; shorter policies are rejected.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '1 year'
SELECT minimum_retention::text
  FROM aegis_authority.orchestration_audit_retention_policy
 WHERE singleton;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
UPDATE aegis_authority.orchestration_audit_retention_policy
   SET minimum_retention = interval '6 months'
 WHERE singleton;
SQL
then
  echo "ERROR: audit retention policy accepted less than one year" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 TRUNCATE aegis_authority.orchestration_audit_events;
"; then
  echo "ERROR: orchestration audit events could be truncated" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 TRUNCATE aegis_authority.orchestration_audit_streams;
"; then
  echo "ERROR: orchestration audit streams could be truncated" >&2
  exit 1
fi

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

echo "PostgreSQL migrations 0001-0007 and 0011, immutable verifier profile lifecycle and registry, workload identity lifecycle, durable execution, tenant isolation, provider idempotency, and append-only evidence smoke checks passed."

# Durable orchestration audit: database-assigned ordering, tenant isolation,
# per-stream idempotency, monotonic timestamps, and immutable event rows.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT SELECT ON aegis_authority.orchestration_audit_streams TO aegis_tenant_test;
GRANT SELECT ON aegis_authority.orchestration_audit_events TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.append_orchestration_audit_event(uuid, text, text, text, text, text, text, text) TO aegis_tenant_test;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
DO $$
DECLARE
    first_sequence bigint;
    second_sequence bigint;
BEGIN
    first_sequence := aegis_authority.append_orchestration_audit_event(
        '10000000-0000-4000-8000-000000000001', 'tenant-a', 'workflow-a', '1.0.0',
        'workflow_planned', NULL, 'human:operator-a', 'audit-key-001'
    );
    second_sequence := aegis_authority.append_orchestration_audit_event(
        '10000000-0000-4000-8000-000000000002', 'tenant-a', 'workflow-a', '1.0.0',
        'approval_requested', 'step-1',
        'human:operator-a', 'audit-key-002'
    );
    IF first_sequence <> 1 OR second_sequence <> 2 THEN
        RAISE EXCEPTION 'unexpected audit sequence values: %, %', first_sequence, second_sequence;
    END IF;
END;
$$;
COMMIT;
SQL

# Another tenant cannot see the stream or append to tenant A's workflow.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.orchestration_audit_events
 WHERE workflow_id = 'workflow-a';
ROLLBACK;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT aegis_authority.append_orchestration_audit_event(
 '10000000-0000-4000-8000-000000000003', 'tenant-a', 'workflow-a', '1.0.0',
 'dry_run_completed', NULL,
 'human:operator-b', 'audit-key-003'
);
COMMIT;
SQL
then
  echo "ERROR: orchestration audit append crossed tenant boundary" >&2
  exit 1
fi

# Duplicate idempotency keys must fail; timestamps are assigned by the database.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.append_orchestration_audit_event(
 '10000000-0000-4000-8000-000000000004', 'tenant-a', 'workflow-a', '1.0.0',
 'dry_run_completed', NULL,
 'human:operator-a', 'audit-key-001'
);
COMMIT;
SQL
then
  echo "ERROR: duplicate orchestration audit idempotency key unexpectedly succeeded" >&2
  exit 1
fi


if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.orchestration_audit_events
 SET actor_id = 'tampered'
 WHERE event_id = '10000000-0000-4000-8000-000000000001';
"; then
  echo "ERROR: orchestration audit UPDATE unexpectedly succeeded" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 DELETE FROM aegis_authority.orchestration_audit_events
 WHERE event_id = '10000000-0000-4000-8000-000000000001';
"; then
  echo "ERROR: orchestration audit DELETE unexpectedly succeeded" >&2
  exit 1
fi

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align --command="
 SELECT
   (SELECT last_sequence FROM aegis_authority.orchestration_audit_streams
     WHERE tenant_id='tenant-a' AND workflow_id='workflow-a' AND workflow_version='1.0.0') = 2
   AND (SELECT count(*) FROM aegis_authority.orchestration_audit_events
     WHERE tenant_id='tenant-a' AND workflow_id='workflow-a' AND workflow_version='1.0.0') = 2
   AND (SELECT min(recorded_at) < max(recorded_at) FROM aegis_authority.orchestration_audit_events
     WHERE tenant_id='tenant-a' AND workflow_id='workflow-a' AND workflow_version='1.0.0');
" | grep -qx t

echo "Durable tenant-scoped orchestration audit persistence checks passed."

# A legal hold protects the exact workflow stream; release requires an actor and reason.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.orchestration_audit_legal_holds (
  hold_id, tenant_id, workflow_id, workflow_version, reason, placed_by
) VALUES (
  '20000000-0000-4000-8000-000000000001', 'tenant-a', 'workflow-a', '1.0.0',
  'F-04 retention smoke legal hold', 'human:security-admin'
);
UPDATE aegis_authority.orchestration_audit_legal_holds
   SET released_by = 'human:security-admin',
       released_at = clock_timestamp(),
       release_reason = 'F-04 retention smoke completed'
 WHERE hold_id = '20000000-0000-4000-8000-000000000001';
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 DELETE FROM aegis_authority.orchestration_audit_legal_holds
 WHERE hold_id = '20000000-0000-4000-8000-000000000001';
"; then
  echo "ERROR: released legal hold was deletable" >&2
  exit 1
fi



# Durable connector dispatch: tenant isolation, idempotent replay, digest conflict,
# and revocation/dispatch serialization boundary.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT SELECT ON aegis_authority.connector_dispatch_intents TO aegis_tenant_test;
GRANT SELECT ON aegis_authority.connector_dispatch_revocations TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.record_connector_dispatch_intent(text, text, text, text, text, text, text, text, text, bytea) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.revoke_connector_dispatch_scope(text, text, text, text, text, text, text) TO aegis_tenant_test;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx created
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'dispatch-exec-1', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'dispatch-key-1', decode(repeat('ab', 32), 'hex')
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx replayed
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'dispatch-exec-retry', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'dispatch-key-1', decode(repeat('ab', 32), 'hex')
);
COMMIT;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'dispatch-exec-conflict', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'dispatch-key-1', decode(repeat('cd', 32), 'hex')
);
COMMIT;
SQL
then
  echo "ERROR: connector dispatch idempotency key accepted a different request digest" >&2
  exit 1
fi

# Revocation is durable and blocks any subsequent intent for the exact step scope.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.revoke_connector_dispatch_scope(
 'tenant-a', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'human:security-admin', 'approval revoked by security review', 'revoke-key-1'
);
COMMIT;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'dispatch-exec-after-revoke', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'dispatch-key-after-revoke', decode(repeat('ef', 32), 'hex')
);
COMMIT;
SQL
then
  echo "ERROR: revoked connector dispatch scope unexpectedly accepted a new intent" >&2
  exit 1
fi

# Tenant B cannot see tenant A's dispatch intent or revocation.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.connector_dispatch_intents
 WHERE execution_id = 'dispatch-exec-1';
ROLLBACK;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.connector_dispatch_revocations
 WHERE workflow_id = 'workflow-dispatch-a';
ROLLBACK;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT aegis_authority.record_connector_dispatch_intent(
 'tenant-a', 'cross-tenant-exec', 'workflow-dispatch-a', '1.0.0', 'step-1',
 'local_evidence_reader', session_user, 'approval-key-1',
 'cross-tenant-key', decode(repeat('ab', 32), 'hex')
);
COMMIT;
SQL
then
  echo "ERROR: connector dispatch function accepted mismatched tenant context" >&2
  exit 1
fi

# Runtime role receives no direct write privileges on dispatch/revocation tables.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'f|f|f|f'
SELECT
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_intents', 'INSERT'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_intents', 'UPDATE'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_revocations', 'INSERT'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_revocations', 'DELETE');
SQL

echo "Durable tenant-scoped connector dispatch idempotency and revocation checks passed."


# Durable human approvals: request idempotency, terminal decisions, self-approval
# prevention, tenant isolation, and approval-gated dispatch-intent creation.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT SELECT ON aegis_authority.connector_approval_requests TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.create_connector_approval_request(text, text, text, text, text, text) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.record_connector_approval_decision(text, text, text, text, text, text, text, text) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.record_approved_connector_dispatch_intent(text, text, text, text, text, text, text, text, text, bytea) TO aegis_tenant_test;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx created
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.create_connector_approval_request(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:requester-a', 'approval-request-key-1'
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx replayed
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.create_connector_approval_request(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:requester-a', 'approval-request-key-1'
);
COMMIT;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:requester-a', 'approved', 'self approval attempt', 'approval-decision-self'
);
COMMIT;
SQL
then
  echo "ERROR: connector approval accepted requester self-approval" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:forged-reviewer', 'approved', 'forged actor test', 'approval-decision-forged'
);
COMMIT;
SQL
then
  echo "ERROR: approval accepted a caller-supplied actor different from the authenticated database principal" >&2
  exit 1
fi

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx recorded
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 session_user, 'approved', 'Reviewed and approved exact step.', 'approval-decision-key-1'
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx replayed
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 session_user, 'approved', 'Reviewed and approved exact step.', 'approval-decision-key-1'
);
COMMIT;
SQL

# An approved, exact-step record is required before a dispatch intent can be created.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx created
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_approved_connector_dispatch_intent(
 'tenant-a', 'approved-dispatch-exec-1', 'workflow-approval-a', '1.0.0',
 'step-approve', 'ticket_draft', session_user, 'approval-decision-key-1',
 'approved-dispatch-key-1', decode(repeat('12', 32), 'hex')
);
COMMIT;
SQL

# A different approver or approval idempotency key cannot borrow the approval.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.record_approved_connector_dispatch_intent(
 'tenant-a', 'forged-approved-dispatch', 'workflow-approval-a', '1.0.0',
 'step-approve', 'ticket_draft', 'human:other-reviewer', 'approval-decision-key-1',
 'forged-dispatch-key', decode(repeat('34', 32), 'hex')
);
COMMIT;
SQL
then
  echo "ERROR: dispatch accepted mismatched approver identity" >&2
  exit 1
fi

# A tenant-B session cannot read tenant-A approval metadata or decide its request.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.connector_approval_requests
 WHERE workflow_id = 'workflow-approval-a';
ROLLBACK;
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT aegis_authority.record_connector_approval_decision(
 'tenant-a', 'workflow-approval-a', '1.0.0', 'step-approve',
 'human:reviewer-b', 'approved', 'cross tenant attempt', 'cross-tenant-approval'
);
COMMIT;
SQL
then
  echo "ERROR: approval decision accepted mismatched tenant context" >&2
  exit 1
fi

# Runtime roles cannot write approval rows directly.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'f|f|f'
SELECT
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_approval_requests', 'INSERT'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_approval_requests', 'UPDATE'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_approval_requests', 'DELETE');
SQL

echo "Durable connector approval and approval-gated dispatch checks passed."


# Durable outbox and fenced worker lease: enqueue only through approved dispatch,
# reclaim expired lease with a new generation/token, reject stale completion.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT EXECUTE ON FUNCTION aegis_authority.enqueue_approved_connector_dispatch(text, text, text, text, text, text, text, text, text, bytea) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.claim_connector_dispatch_outbox(text, text, integer) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.complete_connector_dispatch_outbox(text, text, uuid, bigint) TO aegis_tenant_test;
GRANT EXECUTE ON FUNCTION aegis_authority.retry_connector_dispatch_outbox(text, text, uuid, bigint, text, integer) TO aegis_tenant_test;
GRANT SELECT ON aegis_authority.connector_dispatch_outbox TO aegis_tenant_test;
SQL

# The outbox is writable only through its SECURITY DEFINER contract functions.
# Runtime workers must not be able to bypass approval, tenant checks, or lease fencing.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'f|f|f|f'
SELECT
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_outbox', 'INSERT'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_outbox', 'UPDATE'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_outbox', 'DELETE'),
 has_table_privilege('aegis_tenant_test', 'aegis_authority.connector_dispatch_outbox', 'TRUNCATE');
SQL


if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT * FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', 'forged-worker', 30);
COMMIT;
SQL
then
  echo "ERROR: outbox accepted a caller-supplied worker identity different from the authenticated database principal" >&2
  exit 1
fi

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.enqueue_approved_connector_dispatch(
 'tenant-a', 'outbox-exec-1', 'workflow-approval-a', '1.0.0',
 'step-approve', 'ticket_draft', session_user, 'approval-decision-key-1',
 'outbox-dispatch-key-1', decode(repeat('56', 32), 'hex')
);
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
DO $$
DECLARE
  first_claim record;
  second_claim record;
  stale_rejected boolean := false;
  result text;
BEGIN
  SELECT * INTO first_claim
    FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', session_user, 5);
  IF first_claim.execution_id <> 'outbox-exec-1' OR first_claim.lease_generation <> 1 THEN
    RAISE EXCEPTION 'unexpected first outbox claim';
  END IF;

  PERFORM pg_sleep(6);

  SELECT * INTO second_claim
    FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', session_user, 30);
  IF second_claim.execution_id <> 'outbox-exec-1'
     OR second_claim.lease_generation <> 2
     OR second_claim.lease_token = first_claim.lease_token THEN
    RAISE EXCEPTION 'expired lease was not safely fenced on reclaim';
  END IF;

  BEGIN
    PERFORM aegis_authority.complete_connector_dispatch_outbox(
      'tenant-a', 'outbox-exec-1', first_claim.lease_token, first_claim.lease_generation
    );
  EXCEPTION WHEN OTHERS THEN
    stale_rejected := true;
  END;
  IF NOT stale_rejected THEN RAISE EXCEPTION 'stale worker lease unexpectedly completed'; END IF;

  result := aegis_authority.complete_connector_dispatch_outbox(
    'tenant-a', 'outbox-exec-1', second_claim.lease_token, second_claim.lease_generation
  );
  IF result <> 'completed' THEN RAISE EXCEPTION 'current lease completion failed'; END IF;
  result := aegis_authority.complete_connector_dispatch_outbox(
    'tenant-a', 'outbox-exec-1', second_claim.lease_token, second_claim.lease_generation
  );
  IF result <> 'replayed' THEN RAISE EXCEPTION 'completion replay was not idempotent'; END IF;
END;
$$;
COMMIT;
SQL

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.connector_dispatch_outbox
 WHERE execution_id = 'outbox-exec-1';
ROLLBACK;
SQL

echo "Durable connector dispatch outbox and fenced worker lease checks passed."

# Two independent PostgreSQL sessions contend for one pending outbox row.
# The first transaction holds the row lock; SKIP LOCKED must prevent the
# second worker from claiming the same execution concurrently.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT aegis_authority.enqueue_approved_connector_dispatch(
 'tenant-a', 'outbox-exec-race', 'workflow-approval-a', '1.0.0',
 'step-approve', 'ticket_draft', session_user, 'approval-decision-key-1',
 'outbox-dispatch-race-key', decode(repeat('57', 32), 'hex')
);
COMMIT;
SQL

race_first="$(mktemp)"
race_second="$(mktemp)"
trap 'rm -f "$race_first" "$race_second"' EXIT
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' >"$race_first" &
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT execution_id
  FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', session_user, 30);
SELECT pg_sleep(3);
COMMIT;
SQL
first_pid=$!
sleep 0.5
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' >"$race_second" &
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT execution_id
  FROM aegis_authority.claim_connector_dispatch_outbox('tenant-a', session_user, 30);
COMMIT;
SQL
second_pid=$!
wait "$first_pid"
wait "$second_pid"
grep -qx 'outbox-exec-race' "$race_first"
if grep -qx 'outbox-exec-race' "$race_second"; then
  echo "ERROR: competing worker claimed the same row while the first worker held its lease lock" >&2
  cat "$race_second" >&2
  exit 1
fi
rm -f "$race_first" "$race_second"
trap - EXIT
echo "Concurrent connector outbox claim contention check passed."
