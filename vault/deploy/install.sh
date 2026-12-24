#!/usr/bin/env bash
# Installs or updates TIP Vault on a TIP node machine, in its own containers. Idempotent:
# run it again after editing .env, after git pull, or to repair a half-done install.
#
#   ./install.sh --data-root /mnt/vault-data/tip-vault --node-dir /home/<user>/tip-protocol
#   ./install.sh --roles place,control --make-keys      (the one control machine)
#   ./install.sh                                         (rerun with the saved .env)
#
# Options
#   --data-root PATH     vault data folder (never inside the node's folder)
#   --copy2-root PATH    folder for copy 2 (best on another disk); turned on by switch-copy2.sh
#   --node-dir PATH      the TIP node checkout, read only (default from .env)
#   --node-container N   the node container name (default tip-node)
#   --roles LIST         place, control, tunnel, comma separated (default place)
#   --budget SIZE        most the vault may use here, for example 200g (default from .env)
#   --io-device DEV      disk for the throughput caps (Linux detects it)
#   --make-keys          control role: make missing audit and key log keys in VAULT_SECRETS_DIR
#   --skip-build         use the image already on the machine
#   --install-cron       check disks every 5 minutes with disk-alert.sh (Linux)
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

ROLES=""; DATA_ROOT=""; COPY2_ROOT=""; NODE_DIR_ARG=""; NODE_CT_ARG=""; BUDGET=""; IO_DEV=""
MAKE_KEYS=0; SKIP_BUILD=0; CRON=0
while [ $# -gt 0 ]; do
  case "$1" in
    --data-root) DATA_ROOT="$2"; shift 2 ;;
    --copy2-root) COPY2_ROOT="$2"; shift 2 ;;
    --node-dir) NODE_DIR_ARG="$2"; shift 2 ;;
    --node-container) NODE_CT_ARG="$2"; shift 2 ;;
    --roles) ROLES="$2"; shift 2 ;;
    --budget) BUDGET="$2"; shift 2 ;;
    --io-device) IO_DEV="$2"; shift 2 ;;
    --make-keys) MAKE_KEYS=1; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --install-cron) CRON=1; shift ;;
    -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

info "TIP Vault install on $(hostname)"

# 1. .env from the template, private from the start
if [ ! -f "$ENV_FILE" ]; then
  (umask 077; cp "$DEPLOY_DIR/env.example" "$ENV_FILE")
  ok "wrote $ENV_FILE from env.example"
fi
chmod 600 "$ENV_FILE"
[ -n "$DATA_ROOT" ] && env_set VAULT_DATA_ROOT "$DATA_ROOT"
[ -n "$COPY2_ROOT" ] && env_set VAULT_COPY2_DATA_ROOT "$COPY2_ROOT"
[ -n "$NODE_DIR_ARG" ] && env_set TIP_NODE_DIR "$NODE_DIR_ARG"
[ -n "$NODE_CT_ARG" ] && env_set TIP_NODE_CONTAINER "$NODE_CT_ARG"
[ -n "$BUDGET" ] && env_set VAULT_DISK_BUDGET "$BUDGET"
[ -n "$IO_DEV" ] && env_set VAULT_IO_DEVICE "$IO_DEV"
if [ -n "$ROLES" ]; then
  files=""
  for r in $(echo "$ROLES" | tr ',' ' '); do
    case "$r" in
      place) files="$files:docker-compose.node-place.yml" ;;
      control) files="$files:docker-compose.node-control.yml" ;;
      tunnel) files="$files:docker-compose.node-tunnel.yml" ;;
      *) die "unknown role $r (place, control, tunnel)" ;;
    esac
  done
  env_set COMPOSE_FILE "${files#:}"
fi
load_env

# 2. Required values for the chosen roles, with no placeholders left
need=(VAULT_DATA_ROOT TIP_NODE_DIR VAULT_DISK_BUDGET VAULT_IMAGE)
case ":$COMPOSE_FILE:" in *node-place*) need+=(VAULT_PLACE_ID VAULT_REGION VAULT_DOMAIN VAULT_IDENTITY_URL VAULT_AUDIT_PUB) ;; esac
case ":$COMPOSE_FILE:" in *node-control*) need+=(VAULT_IDENTITY_URL VAULT_SECRETS_DIR VAULT_CONFIG_DIR VAULT_WITNESS_URLS) ;; esac
missing=""
for k in "${need[@]}"; do v="$(env_get "$k")"; case "$v" in ''|*'<'*) missing="$missing $k" ;; esac; done
# The audit public key can come from --make-keys below; everything else must be filled now.
if [ "$MAKE_KEYS" = 1 ]; then missing="${missing/ VAULT_AUDIT_PUB/}"; fi
[ -z "$missing" ] || die "fill these in $ENV_FILE, then run install.sh again:$missing"
for k in VAULT_DATA_ROOT TIP_NODE_DIR; do case "${!k}" in /*) ;; *) die "$k must be an absolute path" ;; esac; done
# Where each place keeps its bytes, and its storage budget (filled from VAULT_DISK_BUDGET for fs).
case ":$COMPOSE_FILE:" in *node-place*)
  check_place_store ""
  case ",${COMPOSE_PROFILES:-}," in *,copy2,*) check_place_store COPY2_ ;; esac ;;
esac
grep -q '^VAULT_BRAKE_RSS_BYTES=' "$ENV_FILE" && warn "VAULT_BRAKE_RSS_BYTES in $ENV_FILE is not used: the brake follows the container's memory cap"
load_env

case ",${COMPOSE_PROFILES:-}," in
  *,backup,*) { [ -n "$(env_get VAULT_BACKUP_PUB)" ] && [ -n "$(env_get VAULT_BACKUP_URL)" ]; } || die "the backup profile needs VAULT_BACKUP_PUB and VAULT_BACKUP_URL in $ENV_FILE" ;;
  *) [ -z "$(env_get VAULT_BACKUP_PUB)" ] || die "VAULT_BACKUP_PUB is set but the backup profile is not on, so the key log would refuse every new entry" ;;
esac

# 3. The vault never touches the node's folders
DOCKER_ROOT="$($DOCKER info -f '{{.DockerRootDir}}' 2>/dev/null || true)"
NODE_CT="${TIP_NODE_CONTAINER:-tip-node}"
node_paths="$TIP_NODE_DIR"
[ -d "$DOCKER_ROOT" ] && node_paths="$node_paths"$'\n'"$DOCKER_ROOT"
if $DOCKER inspect "$NODE_CT" >/dev/null 2>&1; then
  node_paths="$node_paths"$'\n'"$($DOCKER inspect -f '{{range .Mounts}}{{.Source}}{{"\n"}}{{end}}' "$NODE_CT")"
fi
for k in VAULT_DATA_ROOT VAULT_COPY2_DATA_ROOT VAULT_SECRETS_DIR VAULT_CONFIG_DIR; do
  v="${!k:-}"; case "$v" in ''|*'<'*) continue ;; esac
  while IFS= read -r np; do
    [ -n "$np" ] || continue
    paths_overlap "$v" "$np" && die "$k $v overlaps the node's $np. Pick a folder outside the node"
  done <<< "$node_paths"
done
ok "vault folders are apart from every node folder"

# 4. Preflight: Docker, node health, ports, memory. Stops here on any failure.
"$DEPLOY_DIR/preflight.sh" || die "preflight failed; nothing was started"

# 5. Disk: the node's disks keep 30% free with the vault at its full budget
BUDGET_B="$(to_bytes "$VAULT_DISK_BUDGET")" || die "VAULT_DISK_BUDGET is not a size"
roots=("$VAULT_DATA_ROOT")
case ",${COMPOSE_PROFILES:-}," in *,copy2,*) roots+=("$VAULT_COPY2_DATA_ROOT") ;; esac
check_disk_budget "$BUDGET_B" "${roots[@]}" || die "refusing: the disk rule would be broken"

# 6. Folders, owned by the vault uid and private
make_vault_dir "$VAULT_DATA_ROOT"
svc_dirs=""
case ":$COMPOSE_FILE:" in *node-place*) svc_dirs="$svc_dirs place" ;; esac
case ":$COMPOSE_FILE:" in *node-control*) svc_dirs="$svc_dirs audit keylog backup keylog-backup" ;; esac
case ",${COMPOSE_PROFILES:-}," in *,witness,*) svc_dirs="$svc_dirs witness" ;; esac
for d in $svc_dirs; do make_vault_dir "$VAULT_DATA_ROOT/$d"; done
case ",${COMPOSE_PROFILES:-}," in *,copy2,*) make_vault_dir "$VAULT_COPY2_DATA_ROOT" ;; esac
ok "data folders ready under $VAULT_DATA_ROOT"

# 7. Disk device for the throughput caps
if [ -z "${VAULT_IO_DEVICE:-}" ]; then
  [ "$(uname -s)" = Linux ] || die "set VAULT_IO_DEVICE (the disk inside the Docker VM, for example /dev/vda)"
  dev="$(block_device_of "$VAULT_DATA_ROOT")" || die "could not find the disk under $VAULT_DATA_ROOT; pass --io-device"
  env_set VAULT_IO_DEVICE "$dev"; VAULT_IO_DEVICE="$dev"
fi
ok "disk caps apply to $VAULT_IO_DEVICE"

# 8. Image: build from this checkout (keep the previous one for rollback) or pull
if [ "${VAULT_PULL_POLICY:-never}" != never ]; then
  dc pull --quiet
elif [ "$SKIP_BUILD" = 0 ]; then
  if $DOCKER image inspect "$VAULT_IMAGE" >/dev/null 2>&1; then
    $DOCKER tag "$VAULT_IMAGE" "${VAULT_IMAGE%:*}:rollback"
    ok "previous image kept as ${VAULT_IMAGE%:*}:rollback"
  fi
  info "building $VAULT_IMAGE from $VAULT_SRC"
  $DOCKER build -q -t "$VAULT_IMAGE" "$VAULT_SRC" >/dev/null
  ok "built $VAULT_IMAGE"
fi
$DOCKER image inspect "$VAULT_IMAGE" >/dev/null 2>&1 || die "image $VAULT_IMAGE is missing"

# 9. Control role: keys and the places file
if case ":$COMPOSE_FILE:" in *node-control*) true ;; *) false ;; esac; then
  kinds=""
  for k in audit log; do vault_file_exists "$VAULT_SECRETS_DIR/vault-$k-key.json" || kinds="$kinds $k"; done
  case ",${COMPOSE_PROFILES:-}," in *,witness,*) vault_file_exists "$VAULT_SECRETS_DIR/vault-witness-key.json" || kinds="$kinds witness" ;; esac
  if [ -n "$kinds" ]; then
    [ "$MAKE_KEYS" = 1 ] || die "missing keys in $VAULT_SECRETS_DIR:$kinds. Rerun with --make-keys, or copy them in"
    make_vault_dir "$VAULT_SECRETS_DIR"
    info "making keys:$kinds (only public keys are printed)"
    # keygen refuses to overwrite a key, so a rerun can never replace one.
    pub="$($DOCKER run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      -u "${VAULT_UID:-10100}:${VAULT_GID:-10100}" -v "$VAULT_SECRETS_DIR:/out" "$VAULT_IMAGE" \
      node scripts/keygen.js --out /out $kinds)"
    echo "$pub"
    # The audit signing key is what places check (VAULT_AUDIT_PUB). Parsed inside the image,
    # so the host needs no Node.js.
    a="$(printf '%s' "$pub" | $DOCKER run --rm -i --network none "$VAULT_IMAGE" node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{process.stdout.write(JSON.parse(s).public_keys.audit?.sig_pub??"")}catch{}})' 2>/dev/null || true)"
    if [ -n "$a" ] && case "$(env_get VAULT_AUDIT_PUB)" in ''|*'<'*) true ;; *) false ;; esac; then env_set VAULT_AUDIT_PUB "$a"; ok "VAULT_AUDIT_PUB set from the new audit key"; fi
  fi
  vault_file_exists "$VAULT_CONFIG_DIR/places.json" || die "write $VAULT_CONFIG_DIR/places.json (see RUNBOOK.md), then rerun"
  ok "control keys and places.json present"
  # The operations token for the copy 2 switch (POST /v1/coord/ops). The audit service keeps
  # only its SHA-256; the token stays in .env (mode 600) for switch-copy2.sh.
  tok="$(env_get VAULT_OPS_TOKEN)"
  if [ -z "$tok" ] && [ -z "$(env_get VAULT_OPS_TOKEN_SHA256)" ]; then
    tok="$($DOCKER run --rm --network none "$VAULT_IMAGE" node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("hex"))')"
    [ ${#tok} = 64 ] || die "could not make the operations token"
    env_set VAULT_OPS_TOKEN "$tok"
    ok "made the operations token (VAULT_OPS_TOKEN in $ENV_FILE). Copy it to the other place machines' .env for switch-copy2.sh"
  fi
  if [ -n "$tok" ]; then
    h="$(printf '%s' "$tok" | $DOCKER run --rm -i --network none "$VAULT_IMAGE" node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>process.stdout.write(require("crypto").createHash("sha256").update(s).digest("hex")))')"
    [ ${#h} = 64 ] || die "could not hash the operations token"
    env_set VAULT_OPS_TOKEN_SHA256 "$h"
  fi
fi
case ":$COMPOSE_FILE:" in *node-tunnel*)
  t="$DEPLOY_DIR/cloudflared/tunnel.env"
  [ -f "$t" ] || die "copy cloudflared/tunnel.env.example to cloudflared/tunnel.env and paste the tunnel token"
  grep -q '<' "$t" && die "cloudflared/tunnel.env still holds the placeholder"
  chmod 600 "$t" ;;
esac
load_env

# 10. Disk caps file, then start
write_io_override
dc up -d
names="$(service_containers)"
info "waiting for health:" $names
wait_healthy "$names" 180 || die "a vault service did not become healthy; see: docker logs <name>"
ok "vault services healthy"

# 11. Disk alerts every 5 minutes (Linux, the user that runs this script)
if [ "$CRON" = 1 ]; then
  [ "$(uname -s)" = Linux ] || die "--install-cron is for Linux"
  user="${SUDO_USER:-$(id -un)}"
  line="*/5 * * * * $user VAULT_ENV_FILE=$ENV_FILE $DEPLOY_DIR/disk-alert.sh --quiet"
  printf '# TIP Vault disk alerts (install.sh). Remove with uninstall.sh.\n%s\n' "$line" | as_root tee /etc/cron.d/tip-vault-disk >/dev/null
  as_root chmod 644 /etc/cron.d/tip-vault-disk
  ok "disk alerts scheduled in /etc/cron.d/tip-vault-disk"
fi

# 12. Check the result
"$DEPLOY_DIR/preflight.sh" || die "installed, but the after-install checks failed"
ok "TIP Vault is running beside the node. Copy 2: ./switch-copy2.sh on|off"
