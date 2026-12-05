#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export FIM_TEST_PHASE=p02
exec bash "$ROOT/scripts/p00-integration.sh" "${@:-test}"
