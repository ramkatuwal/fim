#!/usr/bin/env bash
set -euo pipefail
PREFIX=${WITNESS_PREFIX:-/opt/fibermap-witness}
STATE=${WITNESS_STATE:-/var/lib/fibermap-witness}
USER=${WITNESS_USER:-fibermap-witness}
SRC=${WITNESS_SRC:-/opt/FIM/witness}
ACTION=${1:-install}
if [ "$(id -u)" -ne 0 ] && [ "${WITNESS_ALLOW_NONROOT:-0}" != "1" ]; then echo "must run as root"; exit 1; fi
if ! command -v python3 >/dev/null; then echo "python3 required"; exit 1; fi
if [ ! -d "$SRC" ]; then echo "witness source not found"; exit 3; fi
if [ -f "$SRC/manifest.sha256" ]; then
  (cd "$SRC" && sha256sum -c manifest.sha256 --quiet) || { echo "package integrity check failed"; exit 4; }
fi
case "$ACTION" in
  uninstall)
    rm -rf "$PREFIX"
    echo "uninstalled package from $PREFIX; state preserved at $STATE"
    ;;
  install|upgrade)
    if [ "${WITNESS_SKIP_USER:-0}" != "1" ]; then
      id -u "$USER" >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin "$USER"
    fi
    mkdir -p "$PREFIX" "$STATE"
    chown root:root "$PREFIX"
    if [ "${WITNESS_ALLOW_NONROOT:-0}" != "1" ]; then chown "$USER:$USER" "$STATE"; fi
    chmod 750 "$STATE"
    cp -r "$SRC"/. "$PREFIX"/
    chown -R root:root "$PREFIX"
    if [ -f "$STATE/state.db" ]; then
      PYTHONPATH="$PREFIX" python3 -c 'import sys; from db.database import connect, init_schema; c=connect(sys.argv[1]); init_schema(c); c.close()' "$STATE/state.db"
    fi
    echo "$ACTION complete: $PREFIX; state preserved at $STATE"
    ;;
  *) echo "usage: install.sh [install|upgrade|uninstall]"; exit 2 ;;
esac
