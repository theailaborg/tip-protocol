#!/usr/bin/env bash
# Turns the second vault copy (copy 2) on or off on this machine. Never touches the node,
# copy 1 or any data: off stops and removes the copy 2 container and keeps its folder.
#
#   ./switch-copy2.sh on
#   ./switch-copy2.sh off
#   ./switch-copy2.sh status
#
# The choice is saved in COMPOSE_PROFILES in .env, so it survives reboots and reinstalls.
# Copy 2 is a place of its own: its id must be listed in the audit service's places.json.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
[ -f "$ENV_FILE" ] || die "no $ENV_FILE; run install.sh first"
load_env
CT=tip-vault-place-2

profiles_without_copy2() { echo "${COMPOSE_PROFILES:-}" | tr ',' '\n' | grep -v '^copy2$' | grep -v '^$' | paste -sd, - || true; }

case "${1:-status}" in
  on)
    for k in VAULT_COPY2_PLACE_ID VAULT_COPY2_REGION VAULT_COPY2_DOMAIN VAULT_COPY2_DATA_ROOT; do
      case "${!k:-}" in ''|*'<'*) die "set $k in $ENV_FILE first" ;; esac
    done
    case "$VAULT_COPY2_DATA_ROOT" in /*) ;; *) die "VAULT_COPY2_DATA_ROOT must be an absolute path" ;; esac
    [ "$VAULT_COPY2_PLACE_ID" != "${VAULT_PLACE_ID:-}" ] || die "copy 2 needs its own place id, not $VAULT_PLACE_ID"
    paths_overlap "$VAULT_COPY2_DATA_ROOT" "$VAULT_DATA_ROOT/place" && die "copy 2 must not share a folder with copy 1"
    while IFS= read -r np; do
      [ -n "$np" ] && paths_overlap "$VAULT_COPY2_DATA_ROOT" "$np" && die "VAULT_COPY2_DATA_ROOT overlaps the node's $np"
    done < <({ [ -n "${TIP_NODE_DIR:-}" ] && echo "$TIP_NODE_DIR"; node_disk_paths; $DOCKER inspect -f '{{range .Mounts}}{{.Source}}{{"\n"}}{{end}}' "${TIP_NODE_CONTAINER:-tip-node}" 2>/dev/null; } || true)
    [ "$(dev_of "$VAULT_COPY2_DATA_ROOT")" = "$(dev_of "$VAULT_DATA_ROOT")" ] && warn "copy 2 is on the same disk as copy 1, so one disk failure loses both. Use another disk when you can"
    check_disk_budget "$(to_bytes "$VAULT_DISK_BUDGET")" "$VAULT_DATA_ROOT" "$VAULT_COPY2_DATA_ROOT" || die "refusing: the disk rule would be broken"
    make_vault_dir "$VAULT_COPY2_DATA_ROOT"
    if [ -z "${VAULT_IO_DEVICE_2:-}" ]; then
      [ "$(uname -s)" = Linux ] || die "set VAULT_IO_DEVICE_2 in $ENV_FILE"
      env_set VAULT_IO_DEVICE_2 "$(block_device_of "$VAULT_COPY2_DATA_ROOT")"
    fi
    p="$(profiles_without_copy2)"; env_set COMPOSE_PROFILES "${p:+$p,}copy2"
    write_io_override
    dc up -d vault-place-2
    wait_healthy "$CT" 120 || die "copy 2 did not become healthy; see: docker logs $CT"
    ok "copy 2 ($VAULT_COPY2_PLACE_ID) is on, on 127.0.0.1:${VAULT_COPY2_PORT:-7601}"
    ;;
  off)
    if $DOCKER inspect "$CT" >/dev/null 2>&1; then
      $DOCKER stop -t 30 "$CT" >/dev/null && $DOCKER rm "$CT" >/dev/null
    fi
    env_set COMPOSE_PROFILES "$(profiles_without_copy2)"
    write_io_override
    ok "copy 2 is off. Its data stays in ${VAULT_COPY2_DATA_ROOT:-?}"
    warn "the audit service marks copies on ${VAULT_COPY2_PLACE_ID:-copy 2} late, then lost after 3 missed audits, and rebuilds them elsewhere. For a long stop, tell the audit operator first"
    ;;
  status)
    case ",${COMPOSE_PROFILES:-}," in *,copy2,*) want=on ;; *) want=off ;; esac
    st="$($DOCKER inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' "$CT" 2>/dev/null || echo absent)"
    echo "copy 2 switch: $want; container: $st"
    ;;
  *) die "usage: $0 on|off|status" ;;
esac
