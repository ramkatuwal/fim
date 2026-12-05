#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

bundle_dir="${1:-artifacts/offline-bundle}"
mkdir -p "$bundle_dir"

node_image='node:24.22.2-bookworm-slim@sha256:c86ecead9e55a5210ac1727de38a4ca840bf03dcaf34dc9749addbf383b1920c'
postgres_image='postgis/postgis:18-3.6@sha256:4a43e3c3e5d55b9208240fc71db543b79c638766280c625a425bd0a2390989c4'
keycloak_image='quay.io/keycloak/keycloak:26.8.1@sha256:3f3c5f8e03c614774b4bd9173b88391fefa4153bfc010d8012d59ad825377332'
app_image="${FIM_OFFLINE_APP_IMAGE:-fibermap:local}"
e2e_image="${FIM_OFFLINE_E2E_IMAGE:-fibermap:e2e-local}"
integration_image="${FIM_OFFLINE_INTEGRATION_IMAGE:-fibermap:integration-test}"

for image in "$node_image" "$postgres_image" "$keycloak_image" "$app_image" "$e2e_image" "$integration_image"; do
  if ! docker image inspect "$image" >/dev/null 2>&1; then
    case "$image" in
      fibermap:*) printf 'Required locally built image is missing: %s\n' "$image" >&2; exit 1 ;;
      *) docker pull "$image" ;;
    esac
  fi
done

docker save --output "$bundle_dir/oci-images.tar" \
  "$app_image" "$postgres_image"
docker save --output "$bundle_dir/test-oci-images.tar" \
  "$node_image" "$keycloak_image" "$e2e_image" "$integration_image"

tar --create --file "$bundle_dir/source-tree.tar" \
  --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner \
  --pax-option=delete=atime,delete=ctime \
  --exclude='.git' \
  --exclude='.env' \
  --exclude='*.env' \
  --exclude='.local-secrets' \
  --exclude='**/__pycache__' --exclude='*.pyc' \
  --exclude='**/node_modules' \
  --exclude='**/dist' \
  --exclude='artifacts' \
  AGENTS.md .gitignore package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc .dockerignore .env.example biome.json tsconfig.base.json \
  Containerfile Containerfile.dockerignore Containerfile.e2e Containerfile.test Containerfile.test.dockerignore \
  docker-compose.yml docker-compose.integration.yml \
  db/bootstrap db/migrations \
  deploy/fibermap-worker-activation deploy/fibermap_compose_context.py deploy/install-worker-activation.sh \
  deploy/Caddyfile deploy/keycloak/Containerfile deploy/keycloak/realm-fibermap.json \
  deploy/sudoers/fibermap-worker-activation deploy/systemd/fibermap-worker.service \
  scripts tests/test_worker_activation_host.py tests/p02-scale-plan.test.mjs \
  .github/workflows \
  apps/api/src apps/api/test apps/api/package.json apps/api/tsconfig.json apps/api/tsconfig.build.json \
  apps/api/vitest.config.ts apps/api/vitest.integration.config.ts \
  apps/web/src apps/web/index.html apps/web/package.json apps/web/tsconfig.json apps/web/vite.config.ts apps/web/playwright.config.ts apps/web/test \
  apps/worker/src apps/worker/package.json apps/worker/tsconfig.json apps/worker/tsconfig.build.json \
  packages/contracts/src packages/contracts/package.json packages/contracts/tsconfig.json packages/contracts/tsconfig.build.json \
  docs/FiberMap-P02-B1-Source-Freeze-Reconciliation-Architect-001.md \
  docs/FiberMap-P02-B1-Review-Disposition-Proposal-001.md \
  docs/phases/phase-00 docs/phases/phase-01 docs/phases/phase-02 docs/architecture docs/governance recovery-review

tar --create --file "$bundle_dir/verification-source.tar" \
  --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner \
  --pax-option=delete=atime,delete=ctime \
  apps/api/test apps/web/test apps/worker/src/activation.test.ts tests/test_worker_activation_host.py \
  docker-compose.integration.yml Containerfile.test Containerfile.test.dockerignore Containerfile.e2e \
  .github/workflows scripts/p00-integration.sh scripts/p00-pitr-drill.sh scripts/p00-offline-smoke.sh \
  scripts/release/tests

proposal005="/tmp/fibermap-p02-b1-runtime-package-design/G2-P02-DESIGN-AMENDMENT-PROPOSAL-005-RUNTIME-PACKAGING-AND-RELEASE-BOUNDARY.md"
proposal005_sha="$(sha256sum "$proposal005" | cut -d' ' -f1)"
[[ "$proposal005_sha" == 'b1427892f2fef686057011d02136bb90303a8319772814d311cae6079fbab592' ]] || {
  printf '%s\n' 'The approved Amendment 005 design input is missing or has a hash mismatch.' >&2
  exit 1
}
tar --create --file "$bundle_dir/governance-evidence.tar" \
  --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner \
  --pax-option=delete=atime,delete=ctime \
  AGENTS.md docs/FiberMap-P02-B1-Source-Freeze-Reconciliation-Architect-001.md \
  docs/FiberMap-P02-B1-Review-Disposition-Proposal-001.md \
  docs/phases/phase-00 docs/phases/phase-01 docs/phases/phase-02 \
  docs/architecture docs/governance recovery-review \
  --transform='s,^G2-P02-DESIGN-AMENDMENT-PROPOSAL-005-RUNTIME-PACKAGING-AND-RELEASE-BOUNDARY.md$,docs/phases/phase-02/G2-P02-DESIGN-AMENDMENT-PROPOSAL-005-RUNTIME-PACKAGING-AND-RELEASE-BOUNDARY.md,' \
  -C /tmp/fibermap-p02-b1-runtime-package-design \
  G2-P02-DESIGN-AMENDMENT-PROPOSAL-005-RUNTIME-PACKAGING-AND-RELEASE-BOUNDARY.md

tar --create --file "$bundle_dir/deployment-files.tar" \
  --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner \
  --pax-option=delete=atime,delete=ctime \
  docker-compose.yml db/bootstrap deploy/fibermap-worker-activation \
  deploy/fibermap_compose_context.py deploy/install-worker-activation.sh \
  deploy/sudoers/fibermap-worker-activation deploy/systemd/fibermap-worker.service \
  deploy/keycloak/realm-fibermap.json

bash scripts/release/inspect-runtime-image.sh "$app_image" "$bundle_dir/runtime-image-inventory.json"
python3 scripts/release/create-offline-scope-manifest.py "$bundle_dir"

python3 scripts/release/create-offline-bundle-manifest.py "$bundle_dir" \
  "$app_image" "$postgres_image" "$node_image" "$keycloak_image" "$e2e_image" "$integration_image"

(cd "$bundle_dir" && sha256sum oci-images.tar test-oci-images.tar \
  source-tree.tar verification-source.tar governance-evidence.tar deployment-files.tar \
  runtime-image-inventory.json bundle-scope-manifest.json bundle-manifest.json) > "$bundle_dir/SHA256SUMS"
printf 'Offline bundle prepared at %s\n' "$bundle_dir"
