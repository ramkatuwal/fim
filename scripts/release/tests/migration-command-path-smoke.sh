#!/usr/bin/env bash
set -euo pipefail

image="${1:-fibermap:amend005-test}"
docker run --rm --network none --entrypoint sh "$image" -ec '
  mkdir -m 700 /tmp/migration-smoke-bin
  REAL_NODE="$(command -v node)"
  export REAL_NODE
  cat > /tmp/migration-smoke-bin/node <<'"'"'NODE_SHIM'"'"'
#!/bin/sh
case "${1:-}" in
  --input-type=module) exit 0 ;;
  *node-pg-migrate*)
    shift
    printf "%s\n" "$*" > /tmp/migration-command-args
    exit 0
    ;;
esac
exec "$REAL_NODE" "$@"
NODE_SHIM
  chmod 700 /tmp/migration-smoke-bin/node
  PATH="/tmp/migration-smoke-bin:$PATH"
  export PATH
  export FIM_MIGRATION_DATABASE_URL="postgresql://nonsecret-test-only.invalid/db"
  sh scripts/migrate.sh
  actual="$(cat /tmp/migration-command-args)"
  expected="up --migrations-dir /app/db/migrations --schema infra --migrations-schema infra --migrations-table schema_migrations --migration-file-language sql"
  test "$actual" = "$expected"
  printf "%s\n" "Compose migration entrypoint -> scripts/migrate.sh -> node-pg-migrate argument dispatch: PASS"
  printf "%s\n" "No database endpoint was available; readiness and migration CLI were test-shimmed, so no migration SQL executed."
'
