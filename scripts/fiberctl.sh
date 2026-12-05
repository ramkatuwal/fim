#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ ! -f .env || ! -f .local-secrets/platform-bootstrap.token ]]; then
  printf '%s\n' 'Run bash scripts/dev-secrets.sh and complete one OIDC login before bootstrap.' >&2
  exit 1
fi

set -a
# shellcheck disable=SC1091
. ./.env
set +a

if [[ "${1:-}" != "bootstrap-platform-operator" || -z "${2:-}" ]]; then
  printf '%s\n' 'Usage: bash scripts/fiberctl.sh bootstrap-platform-operator <principal-uuid>' >&2
  exit 2
fi

exec docker compose --profile dev run --rm \
  -v "$ROOT/.local-secrets:/run/bootstrap:ro" \
  -e "FIM_PLATFORM_AUDIT_SCOPE_ID=$FIM_PLATFORM_AUDIT_SCOPE_ID" \
  migrate node apps/api/dist/fiberctl.js bootstrap-platform-operator "$2" \
    --secret-file /run/bootstrap/platform-bootstrap.token
