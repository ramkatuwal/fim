#!/usr/bin/env bash
set -euo pipefail

: "${POSTGRES_USER:?POSTGRES_USER must be set by the official PostgreSQL entrypoint}"
: "${POSTGRES_DB:?POSTGRES_DB must be set by the official PostgreSQL entrypoint}"
: "${FIM_MIGRATOR_PASSWORD:?FIM_MIGRATOR_PASSWORD is required}"
: "${FIM_API_PASSWORD:?FIM_API_PASSWORD is required}"
: "${FIM_WORKER_PASSWORD:?FIM_WORKER_PASSWORD is required}"
: "${KEYCLOAK_DB_PASSWORD:?KEYCLOAK_DB_PASSWORD is required}"

psql --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  --set=ON_ERROR_STOP=1 \
  --set=fim_migrator_password="$FIM_MIGRATOR_PASSWORD" \
  --set=fim_api_password="$FIM_API_PASSWORD" \
  --set=fim_worker_password="$FIM_WORKER_PASSWORD" \
  --set=keycloak_password="$KEYCLOAK_DB_PASSWORD" \
  --set=fim_database_name="$POSTGRES_DB" <<'SQL'
SELECT 'CREATE ROLE fm_schema_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_schema_owner') \gexec

SELECT 'CREATE ROLE fm_d01_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d01_runtime') \gexec
SELECT 'CREATE ROLE fm_d02_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d02_runtime') \gexec
SELECT 'CREATE ROLE fm_d12_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d12_runtime') \gexec

SELECT 'CREATE ROLE fm_d11_append_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d11_append_owner') \gexec
SELECT 'CREATE ROLE fm_d11_read_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d11_read_owner') \gexec
SELECT 'CREATE ROLE fm_d11_read_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d11_read_runtime') \gexec
SELECT 'CREATE ROLE fm_d11_checkpoint_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d11_checkpoint_writer') \gexec
SELECT 'CREATE ROLE fm_d02_bootstrap_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_d02_bootstrap_owner') \gexec
SELECT 'CREATE ROLE fm_infra_api_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_infra_api_owner') \gexec
SELECT 'CREATE ROLE fm_infra_worker_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_infra_worker_owner') \gexec

SELECT format('CREATE ROLE fm_migrator LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS', :'fim_migrator_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_migrator') \gexec
SELECT format('CREATE ROLE fm_api_login LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS', :'fim_api_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_api_login') \gexec
SELECT format('CREATE ROLE fm_worker_login LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS', :'fim_worker_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fm_worker_login') \gexec
SELECT format('CREATE ROLE keycloak_login LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS', :'keycloak_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'keycloak_login') \gexec

GRANT fm_schema_owner, fm_d11_append_owner, fm_d11_read_owner, fm_d11_checkpoint_writer,
  fm_d02_bootstrap_owner, fm_infra_api_owner, fm_infra_worker_owner TO fm_migrator;
GRANT fm_d11_append_owner, fm_d11_read_owner, fm_d11_checkpoint_writer, fm_d02_bootstrap_owner,
  fm_infra_api_owner, fm_infra_worker_owner TO fm_schema_owner;
GRANT fm_d01_runtime, fm_d02_runtime, fm_d12_runtime TO fm_api_login;
GRANT fm_d11_read_runtime TO fm_api_login;

SELECT format('CREATE DATABASE %I OWNER fm_schema_owner ENCODING ''UTF8'' TEMPLATE template0', :'fim_database_name')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'fim_database_name') \gexec
SELECT 'CREATE DATABASE keycloak OWNER keycloak_login ENCODING ''UTF8'' TEMPLATE template0'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'keycloak') \gexec

REVOKE ALL ON DATABASE :"fim_database_name" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"fim_database_name" TO fm_schema_owner, fm_migrator, fm_api_login, fm_worker_login;
GRANT CREATE ON DATABASE :"fim_database_name" TO fm_schema_owner;
REVOKE ALL ON DATABASE keycloak FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE keycloak TO keycloak_login;
SQL

psql --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set=ON_ERROR_STOP=1 <<'SQL'
CREATE SCHEMA IF NOT EXISTS identity AUTHORIZATION fm_schema_owner;
CREATE SCHEMA IF NOT EXISTS access AUTHORIZATION fm_schema_owner;
CREATE SCHEMA IF NOT EXISTS audit AUTHORIZATION fm_schema_owner;
CREATE SCHEMA IF NOT EXISTS platform AUTHORIZATION fm_schema_owner;
CREATE SCHEMA IF NOT EXISTS infra AUTHORIZATION fm_schema_owner;
CREATE SCHEMA IF NOT EXISTS extensions AUTHORIZATION fm_schema_owner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE EXTENSION IF NOT EXISTS postgis;
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;
GRANT USAGE ON SCHEMA extensions TO fm_d11_append_owner, fm_d11_read_owner;
SQL

if [[ "${P00_ENABLE_REPLICATION_AUTH:-false}" == true ]]; then
  printf 'host replication postgres all scram-sha-256\n' >> "${PGDATA:?PGDATA must be set by the official PostgreSQL entrypoint}/pg_hba.conf"
fi
