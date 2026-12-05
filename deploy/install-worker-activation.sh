#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  printf '%s\n' 'Install the FiberMap worker activation controls as root.' >&2
  exit 1
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose_root=/opt/fibermap

validate_root_directory_chain() {
  local target="$1" current=/ component owner mode mode_value
  local -a components
  [[ "$target" == /* && "$target" != *//* && ( "$target" == / || "$target" != */ ) ]] || {
    printf 'Deployment directory path is not canonical: %s\n' "$target" >&2
    return 1
  }
  owner="$(stat -c '%u' -- /)"
  mode="$(stat -c '%a' -- /)"
  [[ "$owner" == 0 ]] || {
    printf '%s\n' 'Filesystem root is not owned by root.' >&2
    return 1
  }
  mode_value=$((8#$mode))
  (( (mode_value & 0022) == 0 )) || {
    printf '%s\n' 'Filesystem root is group/world writable.' >&2
    return 1
  }
  IFS='/' read -r -a components <<< "${target#/}"
  for component in "${components[@]}"; do
    [[ -n "$component" && "$component" != . && "$component" != .. ]] || {
      printf 'Unsafe path component in deployment directory: %s\n' "$target" >&2
      return 1
    }
    current="${current%/}/$component"
    [[ ! -L "$current" && -d "$current" ]] || {
      printf 'Deployment directory component is missing or a symlink: %s\n' "$current" >&2
      return 1
    }
    owner="$(stat -c '%u' -- "$current")"
    mode="$(stat -c '%a' -- "$current")"
    [[ "$owner" == 0 ]] || {
      printf 'Deployment directory is not root-owned: %s\n' "$current" >&2
      return 1
    }
    mode_value=$((8#$mode))
    (( (mode_value & 0022) == 0 )) || {
      printf 'Deployment directory is group/world writable: %s\n' "$current" >&2
      return 1
    }
  done
}

validate_root_file() {
  local path="$1" owner mode links mode_value
  [[ -f "$path" && ! -L "$path" ]] || {
    printf 'Deployment input is missing or not a regular non-symlink file: %s\n' "$path" >&2
    return 1
  }
  owner="$(stat -c '%u:%g' -- "$path")"
  mode="$(stat -c '%a' -- "$path")"
  links="$(stat -c '%h' -- "$path")"
  [[ "$owner" == '0:0' && "$links" == 1 ]] || {
    printf 'Deployment input has unsafe owner/group/link count: %s\n' "$path" >&2
    return 1
  }
  mode_value=$((8#$mode))
  (( (mode_value & 0022) == 0 )) || {
    printf 'Deployment input is group/world writable: %s\n' "$path" >&2
    return 1
  }
}

for required in docker python3 systemctl systemd-cat systemd-tmpfiles groupadd getent id install visudo; do
  command -v "$required" >/dev/null 2>&1 || {
    printf 'Required host command is unavailable: %s\n' "$required" >&2
    exit 1
  }
done
docker compose version >/dev/null 2>&1 || {
  printf '%s\n' 'The Docker Compose plugin is required for the protected worker execution context.' >&2
  exit 1
}
[[ -d /run/systemd/system ]] || {
  printf '%s\n' 'A systemd-managed self-hosted host is required.' >&2
  exit 1
}
if systemctl is-active --quiet fibermap-worker.service || systemctl is-enabled --quiet fibermap-worker.service; then
  printf '%s\n' 'A worker unit is already active/enabled; inspect it and use the reviewed deactivation procedure before reinstalling controls.' >&2
  exit 1
fi
for directory in \
  "$compose_root" \
  "$compose_root/db" \
  "$compose_root/db/bootstrap" \
  "$compose_root/deploy" \
  "$compose_root/deploy/keycloak"; do
  validate_root_directory_chain "$directory"
done

for input in \
  "$compose_root/docker-compose.yml" \
  "$compose_root/db/bootstrap/00-create-roles-and-databases.sh" \
  "$compose_root/db/bootstrap/01-phase01-runtime-roles.sql" \
  "$compose_root/db/bootstrap/02-phase02-runtime-roles.sql" \
  "$compose_root/deploy/keycloak/realm-fibermap.json" \
  "$compose_root/deploy/fibermap_compose_context.py"; do
  validate_root_file "$input"
done

[[ -f "$compose_root/docker-compose.yml" ]] || {
  printf 'Expected root-owned deployment at %s is not installed.\n' "$compose_root" >&2
  exit 1
}
[[ "$(stat -c '%U:%G:%a' "$compose_root/docker-compose.yml")" == 'root:root:644' ]] || {
  printf '%s\n' 'Deployment Compose file must be root:root mode 0644.' >&2
  exit 1
}

getent group fibermap-activation-operators >/dev/null || groupadd fibermap-activation-operators
getent group fibermap-activation-auditors >/dev/null || groupadd fibermap-activation-auditors
operator_members="$(getent group fibermap-activation-operators | awk -F: '{print $4}')"
if [[ -n "$operator_members" ]]; then
  IFS=',' read -r -a members <<< "$operator_members"
  for member in "${members[@]}"; do
    member_groups=" $(id -nG "$member") "
    for forbidden in docker sudo wheel root lxd libvirt disk adm systemd-journal; do
      if [[ "$member_groups" == *" $forbidden "* ]]; then
        printf 'Activation operator %s also belongs to forbidden privileged group %s.\n' "$member" "$forbidden" >&2
        exit 1
      fi
    done
  done
fi
for directory in /etc/fibermap /var/log/fibermap /var/lib/fibermap; do
  if [[ -L "$directory" ]]; then
    printf 'Refusing symlinked host control directory: %s\n' "$directory" >&2
    exit 1
  fi
  if [[ -e "$directory" && ! -d "$directory" ]]; then
    printf 'Host control path is not a directory: %s\n' "$directory" >&2
    exit 1
  fi
  install -d -o root -g root -m 0750 "$directory"
  [[ "$(stat -c '%U:%G:%a' "$directory")" == 'root:root:750' ]] || {
    printf 'Unsafe ownership/mode for host control directory: %s\n' "$directory" >&2
    exit 1
  }
done
install -d -o root -g root -m 0700 /etc/fibermap/docker-cli
[[ "$(stat -c '%U:%G:%a' /etc/fibermap/docker-cli)" == 'root:root:700' ]] || {
  printf '%s\n' 'Docker CLI configuration directory must be root:root mode 0700.' >&2
  exit 1
}
shopt -s nullglob dotglob
docker_config_entries=(/etc/fibermap/docker-cli/*)
shopt -u nullglob dotglob
[[ "${#docker_config_entries[@]}" -eq 0 ]] || {
  printf '%s\n' 'Docker CLI configuration directory must be empty; named contexts are prohibited.' >&2
  exit 1
}
shopt -s nullglob dotglob
docker_config_entries=(/etc/fibermap/docker-cli/*)
shopt -u nullglob dotglob
[[ "${#docker_config_entries[@]}" -eq 0 ]] || {
  printf '%s\n' 'Docker CLI configuration directory must be empty; named contexts are prohibited.' >&2
  exit 1
}
getent group systemd-journal >/dev/null || {
  printf '%s\n' 'The systemd-journal group is required for persistent activation audit.' >&2
  exit 1
}
if [[ -L /var/log/journal ]]; then
  printf '%s\n' 'Refusing symlinked persistent journal directory.' >&2
  exit 1
fi
if [[ ! -d /var/log/journal ]]; then
  install -d -o root -g systemd-journal -m 2755 /var/log/journal
  systemd-tmpfiles --create --prefix /var/log/journal
  systemctl kill --signal=SIGUSR1 systemd-journald.service
fi
[[ "$(stat -c '%U:%G:%a' /var/log/journal)" == 'root:systemd-journal:2755' ]] || {
  printf '%s\n' 'Persistent journal directory must be root:systemd-journal mode 2755.' >&2
  exit 1
}
[[ -f /etc/fibermap/compose.env && ! -L /etc/fibermap/compose.env ]] || {
  printf '%s\n' 'Root-managed /etc/fibermap/compose.env is required before host worker controls are installed.' >&2
  exit 1
}
[[ "$(stat -c '%U:%G:%a' /etc/fibermap/compose.env)" == 'root:root:600' ]] || {
  printf '%s\n' '/etc/fibermap/compose.env must be root:root mode 0600.' >&2
  exit 1
}
[[ -f /etc/fibermap/docker-daemon.json && ! -L /etc/fibermap/docker-daemon.json ]] || {
  printf '%s\n' 'A root-enrolled /etc/fibermap/docker-daemon.json endpoint identity is required.' >&2
  exit 1
}
getent group docker >/dev/null || {
  printf '%s\n' 'The trusted local Docker socket group is required.' >&2
  exit 1
}
[[ "$(stat -c '%U:%G:%a:%h' /etc/fibermap/docker-daemon.json)" == 'root:root:600:1' ]] || {
  printf '%s\n' 'Docker daemon identity must be root:root mode 0600 with one link.' >&2
  exit 1
}
install -o root -g root -m 0750 "$root/deploy/fibermap-worker-activation" /usr/local/sbin/fibermap-worker-activation
install -o root -g root -m 0644 "$root/deploy/fibermap_compose_context.py" /usr/local/sbin/fibermap_compose_context.py
install -o root -g root -m 0644 "$root/deploy/systemd/fibermap-worker.service" /etc/systemd/system/fibermap-worker.service
install -o root -g root -m 0440 "$root/deploy/sudoers/fibermap-worker-activation" /etc/sudoers.d/fibermap-worker-activation
visudo -cf /etc/sudoers.d/fibermap-worker-activation >/dev/null

if [[ -L /etc/fibermap/worker-activation.env ]]; then
  printf '%s\n' 'Refusing symlinked activation configuration.' >&2
  exit 1
fi
if [[ ! -e /etc/fibermap/worker-activation.env ]]; then
  install -o root -g root -m 0600 "$root/deploy/worker-activation.env" /etc/fibermap/worker-activation.env
fi
[[ "$(stat -c '%U:%G:%a' /etc/fibermap/worker-activation.env)" == 'root:root:600' ]] || {
  printf '%s\n' 'Activation configuration must be root:root mode 0600.' >&2
  exit 1
}
if [[ -L /etc/fibermap/worker-release.env ]]; then
  printf '%s\n' 'Refusing symlinked worker release reference.' >&2
  exit 1
fi
if [[ ! -e /etc/fibermap/worker-release.env ]]; then
  install -o root -g root -m 0644 "$root/deploy/worker-release.env" /etc/fibermap/worker-release.env
fi
[[ "$(stat -c '%U:%G:%a' /etc/fibermap/worker-release.env)" == 'root:root:644' ]] || {
  printf '%s\n' 'Worker release reference must be root:root mode 0644.' >&2
  exit 1
}
[[ "$(< /etc/fibermap/worker-activation.env)" == 'FIM_OUTBOX_DELIVERY_ENABLED=false' ]] || {
  printf '%s\n' 'Installer requires an exact disabled-by-default activation setting.' >&2
  exit 1
}
if [[ -L /var/log/fibermap/worker-activation.jsonl ]]; then
  printf '%s\n' 'Refusing symlinked worker activation log.' >&2
  exit 1
fi
if [[ ! -e /var/log/fibermap/worker-activation.jsonl ]]; then
  install -o root -g fibermap-activation-auditors -m 0640 /dev/null /var/log/fibermap/worker-activation.jsonl
fi
[[ "$(stat -c '%U:%G:%a' /var/log/fibermap/worker-activation.jsonl)" == 'root:fibermap-activation-auditors:640' ]] || {
  printf '%s\n' 'Activation log must be root:fibermap-activation-auditors mode 0640.' >&2
  exit 1
}

# Installation never starts or enables delivery. A governed signed B1 package is required first.
systemctl daemon-reload
printf '%s\n' 'Worker host controls installed disabled. Add only approved named operators to fibermap-activation-operators.'
