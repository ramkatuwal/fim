#!/bin/sh
set -eu

case "$0" in
  /*) SCRIPT_PATH=$0 ;;
  *) SCRIPT_PATH=$PWD/$0 ;;
esac
case "$SCRIPT_PATH" in
  */scripts/migrate.sh) ROOT=${SCRIPT_PATH%/scripts/migrate.sh} ;;
  *) printf '%s\n' 'Cannot resolve application root from migration script path.' >&2; exit 1 ;;
esac
cd "$ROOT/apps/api"
: "${FIM_MIGRATION_DATABASE_URL:?FIM_MIGRATION_DATABASE_URL is required}"
MIGRATIONS_DIR="${FIM_MIGRATIONS_DIR:-$ROOT/db/migrations}"
export DATABASE_URL="$FIM_MIGRATION_DATABASE_URL"

attempt=0
until node --input-type=module -e '
  import { Client } from "pg";
  const client = new Client({ connectionString: process.env.DATABASE_URL });
  try { await client.connect(); await client.end(); }
  catch { await client.end().catch(() => {}); process.exit(1); }
' >/dev/null 2>&1; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 60 ]; then
    printf '%s\n' 'Migration database did not become reachable.' >&2
    exit 1
  fi
  node --input-type=module -e 'await new Promise((resolve) => setTimeout(resolve, 2000))'
done

node ./node_modules/node-pg-migrate/bin/node-pg-migrate.js up \
  --migrations-dir "$MIGRATIONS_DIR" \
  --schema infra \
  --migrations-schema infra \
  --migrations-table schema_migrations \
  --migration-file-language sql
