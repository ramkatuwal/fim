#!/usr/bin/env bash
set -euo pipefail

# Read-only host sampler for an already authorized isolated T39 load.
# It never connects to PostgreSQL or starts/stops benchmark processes.
scratch=''
output=''
pids=()
while (($#)); do
  case "$1" in
    --path) scratch="${2:?--path needs a value}"; shift 2;;
    --output) output="${2:?--output needs a value}"; shift 2;;
    --pid) pids+=("${2:?--pid needs a value}"); shift 2;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2;;
  esac
done
[[ -n "$scratch" && -n "$output" && ${#pids[@]} -gt 0 ]] || {
  printf '%s\n' 'usage: bash scripts/p02-scale-monitor.sh --path <scratch> --pid <postgres-pid> [--pid <loader-pid>] --output artifacts/p02-benchmarks/<run>-host.log' >&2
  exit 2
}
scratch="$(realpath "$scratch")"
[[ -d "$scratch" ]] || { printf '%s\n' 'Scratch path is not a directory.' >&2; exit 2; }
[[ "$output" == artifacts/p02-benchmarks/* ]] || { printf '%s\n' 'Output must be under artifacts/p02-benchmarks/.' >&2; exit 2; }
for pid in "${pids[@]}"; do [[ "$pid" =~ ^[0-9]+$ && -d "/proc/$pid" ]] || { printf 'Invalid/inactive PID: %s\n' "$pid" >&2; exit 2; }; done
absolute_output="$(realpath -m "$output")"
allowed_root="$(realpath artifacts/p02-benchmarks)"
[[ "$absolute_output" == "$allowed_root"/* ]] || { printf '%s\n' 'Output path escapes artifacts/p02-benchmarks.' >&2; exit 2; }
[[ ! -e "$absolute_output" && ! -e "$absolute_output.sha256" ]] || { printf '%s\n' 'Output or checksum already exists.' >&2; exit 2; }
mkdir -p "$(dirname "$absolute_output")"
umask 077
touch "$absolute_output"
printf 'P02-T39 host monitor started=%s scratch=%s pids=%s\n' "$(date -u +%FT%TZ)" "$scratch" "${pids[*]}" >>"$absolute_output"

while true; do
  active=0
  for pid in "${pids[@]}"; do [[ -d "/proc/$pid" ]] && active=$((active+1)); done
  [[ "$active" -gt 0 ]] || break
  {
    printf '\n--- sample %s ---\n' "$(date -u +%FT%TZ)"
    free -b
    df -B1 --output=size,used,avail "$scratch"
    for pid in "${pids[@]}"; do
      if [[ -d "/proc/$pid" ]]; then ps -p "$pid" -o pid=,ppid=,%cpu=,%mem=,rss=,etime=,stat=,comm=; fi
    done
    for f in /sys/fs/cgroup/memory.current /sys/fs/cgroup/memory.max /sys/fs/cgroup/cpu.stat; do
      if [[ -r "$f" ]]; then printf '%s: ' "$f"; while IFS= read -r line; do printf '%s ' "$line"; done <"$f"; printf '\n'; fi
    done
    if command -v iostat >/dev/null; then iostat -dxm 1 1; else printf '%s\n' 'iostat unavailable; install sysstat on the approved benchmark host before T39.'; fi
  } >>"$absolute_output" 2>&1
  sleep 1
done
printf '\nP02-T39 host monitor stopped=%s\n' "$(date -u +%FT%TZ)" >>"$absolute_output"
sha256sum "$absolute_output" >"$absolute_output.sha256"
