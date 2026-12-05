#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bundle_dir="${1:-$ROOT/artifacts/offline-bundle}"
cd "$ROOT"

for file in SHA256SUMS bundle-manifest.json bundle-scope-manifest.json runtime-image-inventory.json \
  oci-images.tar test-oci-images.tar source-tree.tar verification-source.tar \
  governance-evidence.tar deployment-files.tar; do
  [[ -f "$bundle_dir/$file" ]] || {
    printf 'Offline bundle file is missing: %s\n' "$bundle_dir/$file" >&2
    exit 1
  }
done
(cd "$bundle_dir" && sha256sum --check SHA256SUMS)
python3 "$ROOT/scripts/release/verify-offline-bundle.py" "$bundle_dir"
app_image="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["images"]["applicationRuntime"]["reference"])' "$bundle_dir/bundle-manifest.json")"
integration_image="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["images"]["integrationTest"]["reference"])' "$bundle_dir/bundle-manifest.json")"
e2e_image="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["images"]["browserTest"]["reference"])' "$bundle_dir/bundle-manifest.json")"

entries="$(tar --list --file "$bundle_dir/source-tree.tar")"
for required in \
  db/migrations/032-phase-02-d05-coordinated-equipment-move.sql \
  db/migrations/033-phase-02-d05-cable-claim-lifecycle.sql \
  db/migrations/034-phase-02-d05-expired-trace-observation-cleanup.sql \
  db/migrations/035-phase-02-d05-lifecycle-impact-preview.sql \
  db/migrations/036-phase-02-infra-dead-outbox-recovery.sql \
  db/migrations/037-phase-02-d01-principal-status-runtime-acl.sql \
  db/migrations/038-phase-02-outbox-recovery-diagnosis-history.sql \
  db/migrations/039-phase-02-d02-tenant-status-runtime-acl.sql \
  db/migrations/040-phase-02-bounded-redacted-outbox-diagnosis.sql \
  db/migrations/041-phase-02-recovery-generation-escalation.sql \
  db/migrations/042-phase-02-d02-fenced-tenant-status-maintenance.sql \
  apps/worker/tsconfig.build.json packages/contracts/tsconfig.json \
  packages/contracts/tsconfig.build.json deploy/Caddyfile deploy/keycloak/Containerfile \
  apps/api/test/integration/offline-egress.spec.ts \
  docker-compose.yml docker-compose.integration.yml scripts/p00-integration.sh \
  scripts/p00-offline-smoke.sh scripts/p02-scale-benchmark.mjs; do
  found=false
  while IFS= read -r entry; do
    normalized="${entry#./}"
    if [[ "$normalized" == "$required" ]]; then
      found=true
      break
    fi
  done <<< "$entries"
  [[ "$found" == "true" ]] || {
    printf 'Offline source bundle is missing required path: %s\n' "$required" >&2
    exit 1
  }
done
verification_entries="$(tar --list --file "$bundle_dir/verification-source.tar")"
for required in \
  apps/api/test/integration/phase02-upgrade.spec.ts \
  apps/web/test/e2e/p00-golden-path.spec.ts \
  scripts/release/tests/verify-release-bundle.test.mjs; do
  found=false
  while IFS= read -r entry; do
    [[ "${entry#./}" == "$required" ]] && { found=true; break; }
  done <<< "$verification_entries"
  [[ "$found" == true ]] || { printf 'Verification source bundle is missing: %s\n' "$required" >&2; exit 1; }
done
governance_entries="$(tar --list --file "$bundle_dir/governance-evidence.tar")"
for required in \
  docs/phases/phase-02/G2-P02-DESIGN-AMENDMENT-PROPOSAL-005-RUNTIME-PACKAGING-AND-RELEASE-BOUNDARY.md \
  docs/phases/phase-02/G2-P02-DESIGN-AMENDMENT-PROPOSAL-004-INITIAL-WORKER-COMPATIBILITY-BASELINE.md \
  docs/phases/phase-02/G2-P02-DESIGN-AMENDMENT-PROPOSAL-003-DEAD-OUTBOX-RECOVERY.md; do
  found=false
  while IFS= read -r entry; do
    [[ "${entry#./}" == "$required" ]] && { found=true; break; }
  done <<< "$governance_entries"
  [[ "$found" == true ]] || { printf 'Governance evidence bundle is missing: %s\n' "$required" >&2; exit 1; }
done
deployment_entries="$(tar --list --file "$bundle_dir/deployment-files.tar")"
for required in \
  docker-compose.yml db/bootstrap/02-phase02-runtime-roles.sql \
  deploy/fibermap-worker-activation deploy/fibermap_compose_context.py \
  deploy/systemd/fibermap-worker.service deploy/sudoers/fibermap-worker-activation; do
  found=false
  while IFS= read -r entry; do
    [[ "${entry#./}" == "$required" ]] && { found=true; break; }
  done <<< "$deployment_entries"
  [[ "$found" == true ]] || { printf 'Deployment files bundle is missing: %s\n' "$required" >&2; exit 1; }
done
while IFS= read -r entry; do
  normalized="${entry#./}"
  case "$normalized" in
    .env|*/.env|.local-secrets/*|*/.local-secrets/*|*api-key.pem|*api-cert.pem)
      printf 'Offline bundle contains a prohibited local secret path: %s\n' "$normalized" >&2
      exit 1
      ;;
  esac
done <<< "$entries"

docker load --input "$bundle_dir/oci-images.tar"
docker load --input "$bundle_dir/test-oci-images.tar"
for image in \
  'postgis/postgis:18-3.6@sha256:4a43e3c3e5d55b9208240fc71db543b79c638766280c625a425bd0a2390989c4' \
  "$app_image"; do
  docker image inspect "$image" >/dev/null || {
    printf 'Offline image is unavailable after bundle load: %s\n' "$image" >&2
    exit 1
  }
done
for image in \
  'node:24.22.2-bookworm-slim@sha256:c86ecead9e55a5210ac1727de38a4ca840bf03dcaf34dc9749addbf383b1920c' \
  'quay.io/keycloak/keycloak:26.8.1@sha256:3f3c5f8e03c614774b4bd9173b88391fefa4153bfc010d8012d59ad825377332' \
  "$e2e_image" "$integration_image"; do
  docker image inspect "$image" >/dev/null || {
    printf 'Offline verification image is unavailable after load: %s\n' "$image" >&2
    exit 1
  }
done

export FIM_WORKER_IMAGE="$app_image"
export FIM_E2E_TEST_IMAGE="$e2e_image"
export FIM_INTEGRATION_TEST_IMAGE="$integration_image"
export FIM_TEST_USE_PREBUILT_IMAGES=true
exec bash "$ROOT/scripts/p00-integration.sh" test
