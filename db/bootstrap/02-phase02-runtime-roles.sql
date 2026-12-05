-- Phase 02 non-login D05 runtime/function-owner roles.
-- Fresh databases execute this after 01-phase01-runtime-roles.sql.
-- Existing isolated upgrade databases run this file once as the DB administrator.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d05_runtime') THEN
    EXECUTE 'CREATE ROLE fm_d05_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d05_command_owner') THEN
    EXECUTE 'CREATE ROLE fm_d05_command_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_infra_recovery_runtime') THEN
    EXECUTE 'CREATE ROLE fm_infra_recovery_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_infra_recovery_owner') THEN
    EXECUTE 'CREATE ROLE fm_infra_recovery_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS';
  END IF;
END
$$;

GRANT fm_d05_runtime TO fm_api_login;
GRANT fm_d05_command_owner TO fm_migrator, fm_schema_owner;
GRANT fm_infra_recovery_runtime TO fm_api_login;
GRANT fm_infra_recovery_owner TO fm_migrator, fm_schema_owner;
