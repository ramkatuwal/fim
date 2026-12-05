#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -e .env ]]; then
  printf '%s\n' '.env already exists; refusing to overwrite local credentials.' >&2
  exit 1
fi

if [[ -e .local-secrets ]]; then
  printf '%s\n' '.local-secrets already exists; refusing to overwrite local bootstrap material.' >&2
  exit 1
fi

command -v openssl >/dev/null 2>&1 || { printf '%s\n' 'openssl is required to generate local test secrets.' >&2; exit 1; }
umask 077
mkdir -m 700 .local-secrets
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
bootstrap_token="$(rand_hex)"

cat > .env <<EOF
POSTGRES_ADMIN_PASSWORD=${postgres_admin}
FIM_MIGRATOR_PASSWORD=${migrator}
FIM_API_PASSWORD=${api_password}
FIM_WORKER_PASSWORD=${worker_password}
KEYCLOAK_DB_PASSWORD=${keycloak_password}
KC_BOOTSTRAP_ADMIN_USERNAME=local-admin
KC_BOOTSTRAP_ADMIN_PASSWORD=${admin_password}
SESSION_HMAC_KEY=${session_hmac}
OIDC_STATE_ENCRYPTION_KEY=${oidc_state_key}
FIM_PLATFORM_AUDIT_SCOPE_ID=${scope_id}
FIM_DATABASE_URL=postgresql://fm_api_login:${api_password}@db:5432/fibermap
FIM_MIGRATION_DATABASE_URL=postgresql://fm_migrator:${migrator}@db:5432/fibermap?options=-c%20role%3Dfm_schema_owner
FIM_WORKER_DATABASE_URL=postgresql://fm_worker_login:${worker_password}@db:5432/fibermap
OIDC_ISSUER=http://keycloak.localhost:8080/realms/fibermap
OIDC_CLIENT_ID=fibermap-bff
OIDC_REDIRECT_URI=http://localhost:3000/auth/callback
OIDC_POST_LOGOUT_REDIRECT_URI=http://localhost:3000/
APP_BASE_URL=http://localhost:3000
ALLOW_INSECURE_OIDC_HTTP=true
EOF
printf '%s\n' "$bootstrap_token" > .local-secrets/platform-bootstrap.token
chmod 600 .env
chmod 600 .local-secrets/platform-bootstrap.token
printf '%s\n' 'Generated .env with random local-only credentials (mode 0600). It is git-ignored.'
