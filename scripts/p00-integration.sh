#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

command -v docker >/dev/null 2>&1 || { printf '%s\n' 'Docker is required.' >&2; exit 1; }
command -v openssl >/dev/null 2>&1 || { printf '%s\n' 'OpenSSL is required.' >&2; exit 1; }

action="${1:-test}"
integration_phase="${FIM_TEST_PHASE:-p00}"
case "$integration_phase" in
  p00) database_name='fibermap_it'; db_port=15432; keycloak_port=18080; api_port=13000 ;;
  p01) database_name='fibermap_p01_it'; db_port=15433; keycloak_port=18081; api_port=13001 ;;
  p02) database_name='fibermap_p02_it'; db_port=15434; keycloak_port=18082; api_port=13002 ;;
  *) printf 'Unsupported isolated integration phase: %s\n' "$integration_phase" >&2; exit 2 ;;
esac
if [[ "$action" == "test" || "$action" == "new" ]]; then
  run_id="$(openssl rand -hex 6)"
  project="fibermap-${integration_phase}-it-${run_id}"
  secrets_dir=".local-secrets/${integration_phase}-integration-${run_id}"
  env_file="${secrets_dir}/compose.env"
  umask 077
  mkdir -p -m 700 .local-secrets
  chmod 700 .local-secrets
  mkdir -m 700 "$secrets_dir"

  rand_hex() { openssl rand -hex 32; }
  raw_scope="$(openssl rand -hex 16)"
  scope_id="${raw_scope:0:8}-${raw_scope:8:4}-4${raw_scope:13:3}-a${raw_scope:17:3}-${raw_scope:20:12}"
  postgres_admin="$(rand_hex)"
  migrator="$(rand_hex)"
  api_password="$(rand_hex)"
  worker_password="$(rand_hex)"
  keycloak_password="$(rand_hex)"
  admin_password="$(rand_hex)"
  session_hmac="$(rand_hex)"
  oidc_state_key="$(rand_hex)"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "${secrets_dir}/api-key.pem" \
    -out "${secrets_dir}/api-cert.pem" -days 2 -subj '/CN=api' \
    -addext 'subjectAltName=DNS:api' >/dev/null 2>&1
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "${secrets_dir}/db-server-key.pem" \
    -out "${secrets_dir}/db-server-cert.pem" -days 2 -subj '/CN=db' \
    -addext 'subjectAltName=DNS:db' >/dev/null 2>&1
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "${secrets_dir}/pitr-backup-key.pem" \
    -out "${secrets_dir}/pitr-backup-cert.pem" -days 2 -subj '/CN=P00 synthetic backup recipient' >/dev/null 2>&1
  chmod 600 "${secrets_dir}/api-key.pem" "${secrets_dir}/db-server-key.pem" \
    "${secrets_dir}/pitr-backup-key.pem"
  # Synthetic API TLS key is readable only inside the test mount; its host parent remains mode 0700.
  chmod 644 "${secrets_dir}/api-key.pem"
  chmod 755 "$secrets_dir"
  chmod 644 "${secrets_dir}/api-cert.pem" "${secrets_dir}/db-server-cert.pem" \
    "${secrets_dir}/pitr-backup-cert.pem"

  {
    printf 'TEST_COMPOSE_PROJECT=%s\n' "$project"
    printf 'TEST_PHASE=%s\n' "$integration_phase"
    printf 'TEST_DATABASE_NAME=%s\n' "$database_name"
    printf 'TLS_SECRET_DIR=%s/%s\n' "$ROOT" "$secrets_dir"
    printf 'DB_BIND=127.0.0.1:%s\n' "$db_port"
    printf 'KEYCLOAK_BIND=127.0.0.1:%s\n' "$keycloak_port"
    printf 'KEYCLOAK_CONTAINER_PORT=18080\n'
    printf 'API_BIND=127.0.0.1:%s\n' "$api_port"
    printf 'POSTGRES_ADMIN_PASSWORD=%s\n' "$postgres_admin"
    printf 'FIM_MIGRATOR_PASSWORD=%s\n' "$migrator"
    printf 'FIM_API_PASSWORD=%s\n' "$api_password"
    printf 'FIM_WORKER_PASSWORD=%s\n' "$worker_password"
    printf 'KEYCLOAK_DB_PASSWORD=%s\n' "$keycloak_password"
    printf 'KC_BOOTSTRAP_ADMIN_USERNAME=integration-admin\n'
    printf 'KC_BOOTSTRAP_ADMIN_PASSWORD=%s\n' "$admin_password"
    printf 'SESSION_HMAC_KEY=%s\n' "$session_hmac"
    printf 'OIDC_STATE_ENCRYPTION_KEY=%s\n' "$oidc_state_key"
    printf 'FIM_PLATFORM_AUDIT_SCOPE_ID=%s\n' "$scope_id"
    printf 'FIM_DATABASE_URL=postgresql://fm_api_login:%s@db:5432/%s\n' "$api_password" "$database_name"
    printf 'FIM_DATABASE_HOST_URL=postgresql://fm_api_login:%s@127.0.0.1:%s/%s\n' "$api_password" "$db_port" "$database_name"
    printf 'FIM_MIGRATION_DATABASE_URL=postgresql://fm_migrator:%s@db:5432/%s?options=-c%%20role%%3Dfm_schema_owner\n' "$migrator" "$database_name"
    printf 'FIM_MIGRATION_DATABASE_HOST_URL=postgresql://fm_migrator:%s@127.0.0.1:%s/%s?options=-c%%20role%%3Dfm_schema_owner\n' "$migrator" "$db_port" "$database_name"
    printf 'FIM_WORKER_DATABASE_URL=postgresql://fm_worker_login:%s@db:5432/%s\n' "$worker_password" "$database_name"
    printf 'OIDC_ISSUER=http://keycloak:18080/realms/fibermap\n'
    printf 'OIDC_CLIENT_ID=fibermap-bff\n'
    printf 'OIDC_REDIRECT_URI=https://api:3000/auth/callback\n'
    printf 'OIDC_POST_LOGOUT_REDIRECT_URI=https://api:3000/\n'
    printf 'APP_BASE_URL=https://api:3000\n'
    printf 'ALLOW_INSECURE_OIDC_HTTP=true\n'
    printf 'TEST_ISOLATED_DB=true\n'
    printf 'TEST_ALLOW_PLATFORM_BOOTSTRAP=true\n'
    printf 'TEST_EXPECTED_DB=%s\n' "$database_name"
    printf 'TEST_API_URL=http://api:3000\n'
  } > "$env_file"
  chmod 600 "$env_file"
  printf '%s\n' "$run_id" > "${secrets_dir}/run-id"
  chmod 600 "${secrets_dir}/run-id"
  if [[ "$action" == "new" ]]; then
    printf 'Created isolated credentials for %s at %s\n' "$project" "$env_file"
    exit 0
  fi
elif [[ "$action" == "stop" ]]; then
  run_id="${2:-}"
  [[ "$run_id" =~ ^[a-f0-9]{12}$ ]] || {
    printf '%s\n' 'Usage: scripts/p00-integration.sh stop <12-character-run-id>' >&2
    exit 2
  }
  secrets_dir=".local-secrets/${integration_phase}-integration-${run_id}"
  env_file="${secrets_dir}/compose.env"
  [[ -f "$env_file" ]] || { printf '%s\n' 'Integration credentials were not found.' >&2; exit 2; }
  set -a
  # Generated by this script using strict mode 0600 and hex-only credential values.
  source "$env_file"
  set +a
  export TEST_ENV_FILE="$ROOT/$env_file"
  export E2E_RESULTS_DIR="$ROOT/artifacts/browser-tests/$run_id"
  docker compose --project-name "$TEST_COMPOSE_PROJECT" --env-file "$env_file" \
    -f docker-compose.yml -f docker-compose.integration.yml --profile integration down --volumes
  exit 0
else
  printf '%s\n' 'Usage: scripts/p00-integration.sh [test|new|stop <12-character-run-id>] (default phase: p00; set FIM_TEST_PHASE=p01 or p02 for isolated Phase 01/02)' >&2
  exit 2
fi

set -a
# Generated by this script using strict mode 0600 and hex-only credential values.
source "$env_file"
set +a
export TEST_ENV_FILE="$ROOT/$env_file"
e2e_results_dir="artifacts/browser-tests/$run_id"
mkdir -p "$e2e_results_dir"
export E2E_RESULTS_DIR="$ROOT/$e2e_results_dir"

compose=(docker compose --project-name "$TEST_COMPOSE_PROJECT" --env-file "$env_file" \
  -f docker-compose.yml -f docker-compose.integration.yml --profile integration)
log_dir="artifacts/integration-tests"
mkdir -p "$log_dir"
log_file="${log_dir}/${run_id}.log"
set +e
build_args=(--build)
if [[ "${FIM_TEST_USE_PREBUILT_IMAGES:-false}" == "true" ]]; then
  build_args=()
fi
"${compose[@]}" up "${build_args[@]}" --abort-on-container-exit --exit-code-from recovery-tests \
  recovery-tests 2>&1 | tee "$log_file"
test_status=${PIPESTATUS[0]}
set -e
if [[ "$test_status" -ne 0 ]]; then
  printf '\n%s\n' '--- Complete service logs for failed isolated integration run ---' | tee -a "$log_file"
  "${compose[@]}" logs --no-color 2>&1 | tee -a "$log_file"
else
  printf '\n%s\n' '--- Browser and integration test results ---' | tee -a "$log_file"
  "${compose[@]}" logs --no-color browser-tests integration-tests recovery-tests 2>&1 | tee -a "$log_file"
fi
"${compose[@]}" down --volumes
printf 'Integration run %s exited %s; full output: %s\n' "$run_id" "$test_status" "$log_file"
exit "$test_status"
