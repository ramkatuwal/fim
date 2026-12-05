-- Phase 01 non-login runtime/function-owner roles.
-- Fresh databases execute this after 00-create-roles-and-databases.sh.
-- Existing databases may run this file once with the database administration role
-- before applying Phase 01 migrations. It never creates login credentials.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d03_runtime') THEN
    EXECUTE 'CREATE ROLE fm_d03_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d04_runtime') THEN
    EXECUTE 'CREATE ROLE fm_d04_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d01_read_owner') THEN
    EXECUTE 'CREATE ROLE fm_d01_read_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d02_authz_owner') THEN
    EXECUTE 'CREATE ROLE fm_d02_authz_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d03_command_owner') THEN
    EXECUTE 'CREATE ROLE fm_d03_command_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d04_command_owner') THEN
    EXECUTE 'CREATE ROLE fm_d04_command_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS';
  END IF;
END
$$;

GRANT fm_d03_runtime, fm_d04_runtime TO fm_api_login;
GRANT fm_d01_read_owner, fm_d02_authz_owner, fm_d03_command_owner, fm_d04_command_owner
  TO fm_schema_owner;
DO $$
BEGIN
  EXECUTE pg_catalog.format('GRANT CREATE ON DATABASE %I TO fm_schema_owner', pg_catalog.current_database());
END
$$;
