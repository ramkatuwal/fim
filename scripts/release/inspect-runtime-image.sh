#!/usr/bin/env bash
set -euo pipefail

image="${1:?usage: inspect-runtime-image.sh <image-ref> [report.json]}"
report="${2:-}"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/fibermap-runtime-inspect.XXXXXX")"
container="fibermap-inspect-$(openssl rand -hex 6)"
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

docker image inspect "$image" >/dev/null
docker image save --output "$tmp/image-save.tar" "$image"
docker create --name "$container" "$image" >/dev/null
docker export --output "$tmp/rootfs.tar" "$container"
if python3 "$(dirname "$0")/inspect-runtime-archive.py" \
    "$tmp/image-save.tar" "$tmp/rootfs.tar" "$image" > "$tmp/report.json"; then
  inspect_status=0
else
  inspect_status=$?
fi

if [[ -n "$report" ]]; then
  install -m 0644 "$tmp/report.json" "$report"
else
  while IFS= read -r line; do printf '%s\n' "$line"; done < "$tmp/report.json"
fi
exit "$inspect_status"
