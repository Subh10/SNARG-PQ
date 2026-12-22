-- Forward-only hardening for OIDC login transaction storage.
-- Migration 0018 may have left SECURITY DEFINER objects owned by the
-- migration executor. Transfer them to the dedicated non-login owner before
-- granting the narrowly scoped broker capability role.
BEGIN;

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'snarg_oidc_broker') THEN
    CREATE ROLE snarg_oidc_broker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'snarg_api_runtime') THEN
    CREATE ROLE snarg_api_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'snarg_worker_runtime') THEN
    CREATE ROLE snarg_worker_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END;
$roles$;

ALTER ROLE snarg_oidc_broker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE snarg_api_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE snarg_worker_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

DO $owner_check$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
     WHERE rolname = 'snarg_authority_owner'
       AND NOT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb
       AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls
  ) THEN
    RAISE EXCEPTION 'snarg_authority_owner is missing or has unsafe role attributes';
  END IF;
END;
$owner_check$;

-- PostgreSQL requires the new owner to have CREATE on the containing schema
-- during ownership transfer. Remove this temporary capability in this txn.
GRANT USAGE, CREATE ON SCHEMA aegis_authority TO snarg_authority_owner;

ALTER TABLE aegis_authority.oidc_login_transactions OWNER TO snarg_authority_owner;
ALTER FUNCTION aegis_authority.store_oidc_login_transaction(bytea, bytea, bytea, integer)
  OWNER TO snarg_authority_owner;
ALTER FUNCTION aegis_authority.consume_oidc_login_transaction(bytea, bytea)
  OWNER TO snarg_authority_owner;

-- Both function bodies use schema-qualified object references.
ALTER FUNCTION aegis_authority.store_oidc_login_transaction(bytea, bytea, bytea, integer)
  SET search_path = pg_catalog;
ALTER FUNCTION aegis_authority.consume_oidc_login_transaction(bytea, bytea)
  SET search_path = pg_catalog;

REVOKE CREATE ON SCHEMA aegis_authority FROM snarg_authority_owner;
GRANT USAGE ON SCHEMA aegis_authority TO snarg_oidc_broker;

REVOKE ALL ON TABLE aegis_authority.oidc_login_transactions
  FROM PUBLIC, snarg_oidc_broker, snarg_api_runtime, snarg_worker_runtime;
REVOKE ALL ON FUNCTION aegis_authority.store_oidc_login_transaction(bytea, bytea, bytea, integer)
  FROM PUBLIC, snarg_oidc_broker, snarg_api_runtime, snarg_worker_runtime;
REVOKE ALL ON FUNCTION aegis_authority.consume_oidc_login_transaction(bytea, bytea)
  FROM PUBLIC, snarg_oidc_broker, snarg_api_runtime, snarg_worker_runtime;

GRANT EXECUTE ON FUNCTION aegis_authority.store_oidc_login_transaction(bytea, bytea, bytea, integer)
  TO snarg_oidc_broker;
GRANT EXECUTE ON FUNCTION aegis_authority.consume_oidc_login_transaction(bytea, bytea)
  TO snarg_oidc_broker;

COMMIT;
