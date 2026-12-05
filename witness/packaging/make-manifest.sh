#!/usr/bin/env bash
set -euo pipefail
SRC=${WITNESS_SRC:-/opt/FIM/witness}
cd "$SRC"
find . -type f ! -name manifest.sha256 ! -name '*.pyc' ! -path './__pycache__/*' -print0 | sort -z | xargs -0 sha256sum > manifest.sha256
echo "manifest written: $SRC/manifest.sha256"
