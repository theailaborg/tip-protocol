#!/usr/bin/env bash
# The quick lever when the TIP node slows down. Acts on vault containers only.
#
#   ./pause.sh            stop every vault container now (they stay stopped after a reboot)
#   ./pause.sh --throttle cut the vault's CPU to a quarter of its cap, live, without a stop
#   ./pause.sh --resume   start them again with the caps from .env
#
# Stopping keeps all data. Places that are stopped miss audits; after 3 misses the audit
# service rebuilds their copies elsewhere, so resume within a day or tell the audit operator.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
load_env
NODE_CT="${TIP_NODE_CONTAINER:-tip-node}"
running() { for c in $(vault_containers); do [ "$c" = "$NODE_CT" ] && continue; [ "$($DOCKER inspect -f '{{.State.Running}}' "$c")" = true ] && echo "$c"; done; true; }

case "${1:-}" in
  '')
    for c in $(running); do $DOCKER stop -t 30 "$c" >/dev/null && ok "stopped $c"; done
    ok "vault stopped. The node was not touched. Resume with ./pause.sh --resume"
    ;;
  --throttle)
    for c in $(running); do
      n="$($DOCKER inspect -f '{{.HostConfig.NanoCpus}}' "$c")"; [ "$n" -gt 0 ] || n=500000000
      q="$(awk -v n="$n" 'BEGIN{v=n/4/1e9; if (v<0.05) v=0.05; printf "%.2f", v}')"
      $DOCKER update --cpus "$q" "$c" >/dev/null && ok "$c now capped at $q CPU"
    done
    info "throttle lasts until the next ./pause.sh --resume or install.sh"
    ;;
  --resume)
    [ -f "$ENV_FILE" ] || die "no $ENV_FILE; run install.sh"
    # Recreate so every cap comes back exactly as .env and the compose files say.
    dc up -d --force-recreate
    wait_healthy "$(service_containers)" 180 && ok "vault running again"
    ;;
  *) die "usage: $0 [--throttle|--resume]" ;;
esac
