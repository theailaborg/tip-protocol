#!/usr/bin/env bash
# Stops and removes the vault containers and the vault network on this machine. Nothing
# else: the TIP node, its containers, volumes and folders are never touched.
#
#   ./uninstall.sh            remove the vault containers, keep all vault data and keys
#   ./uninstall.sh --purge    also delete the vault data folders, after a typed confirmation
#
# Keys in VAULT_SECRETS_DIR and .env are always kept; delete them by hand only when the
# deployment is retired for good. Images are kept for a later reinstall.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
load_env
PURGE=0
case "${1:-}" in --purge) PURGE=1 ;; '') ;; *) die "usage: $0 [--purge]" ;; esac
NODE_CT="${TIP_NODE_CONTAINER:-tip-node}"

# Only containers carrying the vault label, and never the node, whatever the label says.
targets="$(vault_containers)"
for c in $targets; do
  [ "$c" = "$NODE_CT" ] && die "refusing: $NODE_CT carries the vault label"
  case "$c" in tip-vault-*) ;; *) die "refusing: unexpected container $c carries the vault label" ;; esac
done

if [ -f "$ENV_FILE" ]; then dc --profile copy2 --profile witness down --timeout 30 || true; fi
for c in $(vault_containers); do $DOCKER rm -f "$c" >/dev/null && ok "removed $c"; done
$DOCKER network rm tip-vault-net >/dev/null 2>&1 && ok "removed network tip-vault-net" || true
if [ -f /etc/cron.d/tip-vault-disk ]; then as_root rm -f /etc/cron.d/tip-vault-disk && ok "removed the disk alert schedule"; fi
ok "vault containers removed. The node was not touched"

[ "$PURGE" = 1 ] || { info "vault data kept in ${VAULT_DATA_ROOT:-?} ${VAULT_COPY2_DATA_ROOT:+and $VAULT_COPY2_DATA_ROOT}"; exit 0; }

# --purge: delete only the folders this kit made, after checking each is not the node's.
dirs=""
for d in place audit keylog witness backup keylog-backup; do [ -d "${VAULT_DATA_ROOT:-/nonexistent}/$d" ] && dirs="$dirs $VAULT_DATA_ROOT/$d"; done
case "${VAULT_COPY2_DATA_ROOT:-}" in ''|*'<'*) ;; *) [ -d "$VAULT_COPY2_DATA_ROOT" ] && dirs="$dirs $VAULT_COPY2_DATA_ROOT" ;; esac
[ -n "$dirs" ] || { info "no vault data folders found"; exit 0; }
for d in $dirs; do
  while IFS= read -r np; do
    [ -n "$np" ] && paths_overlap "$d" "$np" && die "refusing: $d overlaps the node's $np"
  done < <({ [ -n "${TIP_NODE_DIR:-}" ] && echo "$TIP_NODE_DIR"; node_disk_paths; } || true)
done
echo "These folders and every file in them will be deleted. Files stored only here are lost:"
for d in $dirs; do printf '  %s  (%s)\n' "$d" "$(du -sh "$d" 2>/dev/null | cut -f1)"; done
phrase="delete vault data on $(hostname)"
printf 'Type "%s" to go on: ' "$phrase"
read -r answer
[ "$answer" = "$phrase" ] || die "not confirmed; nothing deleted"
for d in $dirs; do { rm -rf -- "$d" 2>/dev/null || as_root rm -rf -- "$d"; } && [ ! -e "$d" ] && ok "deleted $d"; done
info "keys in ${VAULT_SECRETS_DIR:-?} and $ENV_FILE were kept"
