# Shared helpers for the TIP Vault node deployment scripts. Sourced, never run.
# Works on Linux (the node machines) and on macOS (local tests only).
# shellcheck shell=bash

DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
VAULT_SRC="$(cd "$DEPLOY_DIR/.." && pwd -P)"
ENV_FILE="${VAULT_ENV_FILE:-$DEPLOY_DIR/.env}"

# Ports the vault may use on the host. All of them must stay on loopback.
VAULT_HOST_PORTS="7600 7601 7670 7680 7690"

if [ -t 1 ]; then C_RED=$'\e[31m'; C_YEL=$'\e[33m'; C_GRN=$'\e[32m'; C_OFF=$'\e[0m'; else C_RED=""; C_YEL=""; C_GRN=""; C_OFF=""; fi
info() { printf '== %s\n' "$*"; }
ok()   { printf '%sOK%s   %s\n' "$C_GRN" "$C_OFF" "$*"; }
warn() { printf '%sWARN%s %s\n' "$C_YEL" "$C_OFF" "$*" >&2; }
fail() { printf '%sFAIL%s %s\n' "$C_RED" "$C_OFF" "$*" >&2; }
die()  { fail "$*"; exit 1; }

# Docker, with sudo when the user is not in the docker group (same rule as the node's upgrade script).
docker_cmd() {
  if docker info >/dev/null 2>&1; then echo docker
  elif command -v sudo >/dev/null 2>&1 && sudo -n docker info >/dev/null 2>&1; then echo "sudo docker"
  else echo docker; fi
}
DOCKER="${DOCKER:-$(docker_cmd)}"

# Compose always runs from the deploy folder in a clean environment, so .env is the one
# source of truth (values exported in this shell can never override it).
clean_env() { env -i PATH="$PATH" HOME="$HOME" ${DOCKER_HOST:+DOCKER_HOST="$DOCKER_HOST"} ${DOCKER_CONTEXT:+DOCKER_CONTEXT="$DOCKER_CONTEXT"} "$@"; }
dc() { (cd "$DEPLOY_DIR" && clean_env $DOCKER compose --env-file "$ENV_FILE" "$@"); }

# Root for filesystem changes outside the user's own folders.
as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }
# A file in a folder only the vault user may enter (mode 700 or 711): ask as root when needed.
vault_file_exists() { [ -f "$1" ] || as_root test -f "$1" 2>/dev/null; }

# .env helpers. Values are written verbatim; keys are plain names.
env_get() { [ -f "$ENV_FILE" ] || return 0; sed -n "s/^$1=//p" "$ENV_FILE" | tail -1 | sed -e 's/^"//' -e 's/"$//'; }
env_set() {
  local k="$1" v="$2" tmp
  tmp="$(mktemp "${ENV_FILE}.XXXXXX")"
  if grep -q "^$k=" "$ENV_FILE" 2>/dev/null; then
    awk -v k="$k" -v v="$v" 'BEGIN{FS=OFS="="} $1==k{print k "=" v; next} {print}' "$ENV_FILE" > "$tmp"
  else
    cat "$ENV_FILE" > "$tmp"; printf '%s=%s\n' "$k" "$v" >> "$tmp"
  fi
  chmod 600 "$tmp"; mv "$tmp" "$ENV_FILE"
}
# Load .env into this shell (only simple KEY=value lines).
load_env() {
  [ -f "$ENV_FILE" ] || return 0
  local line k v
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    k="${line%%=*}"; v="${line#*=}"; v="${v%\"}"; v="${v#\"}"
    case "$k" in *[!A-Za-z0-9_]*|'') continue ;; esac
    [ -n "${!k+x}" ] || export "$k=$v"
  done < "$ENV_FILE"
}

# The nearest existing folder for a path (so checks work before the folder is made).
existing_parent() { local p="$1"; while [ ! -e "$p" ]; do p="$(dirname "$p")"; done; echo "$p"; }
real_path() { local p; p="$(existing_parent "$1")"; (cd "$p" 2>/dev/null && pwd -P) || echo "$p"; }
# True when $1 is $2 or inside it, or $2 is inside $1 (either way they share files).
paths_overlap() {
  local a b; a="$(real_path "$1")"; b="$(real_path "$2")"
  case "$a/" in "$b"/*) return 0 ;; esac
  case "$b/" in "$a"/*) return 0 ;; esac
  return 1
}
# Device number of the filesystem that holds a path.
dev_of() { local p; p="$(existing_parent "$1")"; stat -c %d "$p" 2>/dev/null || stat -f %d "$p"; }
# Disk sizes in KiB for the filesystem holding a path: total used available.
disk_kb() { local p; p="$(existing_parent "$1")"; df -Pk "$p" | awk 'NR==2{print $2, $3, $4}'; }
# Percent used, as df shows it (used / (used + available), rounded up).
disk_used_pct() { local t u a; read -r t u a < <(disk_kb "$1"); echo $(( (u * 100 + (u + a) - 1) / (u + a) )); }
# The block device under a path, as a whole disk, for blkio limits (Linux only).
block_device_of() {
  local p src parent
  p="$(existing_parent "$1")"
  src="$(df -P "$p" | awk 'NR==2{print $1}')"
  case "$src" in /dev/*) ;; *) return 1 ;; esac
  src="$(readlink -f "$src" 2>/dev/null || echo "$src")"
  if command -v lsblk >/dev/null 2>&1; then
    parent="$(lsblk -no pkname "$src" 2>/dev/null | head -1)"
    # A partition or a dm device on one disk: limit the disk itself (cgroup v2 io.max takes whole disks).
    if [ -n "$parent" ]; then echo "/dev/$parent"; return 0; fi
  fi
  echo "$src"
}
# Bytes from a size like 200g, 512m, 10737418240.
to_bytes() {
  local v="$1" n u
  n="${v%%[!0-9]*}"; u="${v#"$n"}"
  case "$(echo "$u" | tr '[:upper:]' '[:lower:]')" in
    ''|b) echo "$n" ;; k|kb|kib) echo $(( n * 1024 )) ;; m|mb|mib) echo $(( n * 1024 ** 2 )) ;;
    g|gb|gib) echo $(( n * 1024 ** 3 )) ;; t|tb|tib) echo $(( n * 1024 ** 4 )) ;; *) return 1 ;;
  esac
}
# Containers that belong to this kit (label set in every compose file).
vault_containers() { $DOCKER ps -a --filter label=org.theailab.tip-vault=1 --format '{{.Names}}'; }

# Which vault services the files in COMPOSE_FILE define, with active profiles applied.
active_services() { dc config --services 2>/dev/null; }

# Writes io-limits.generated.yml: blkio caps on the real device for every active service.
# Compose 2.x cannot cast these numbers from .env, so they are written as literals here.
write_io_override() {
  local out="$DEPLOY_DIR/io-limits.generated.yml" dev1 dev2 rb wb ri wi svc dev files
  dev1="$(env_get VAULT_IO_DEVICE)"; dev2="$(env_get VAULT_IO_DEVICE_2)"
  rb="$(to_bytes "$(env_get VAULT_IO_READ_BPS)")" || die "VAULT_IO_READ_BPS is not a size"
  wb="$(to_bytes "$(env_get VAULT_IO_WRITE_BPS)")" || die "VAULT_IO_WRITE_BPS is not a size"
  ri="$(env_get VAULT_IO_READ_IOPS)"; wi="$(env_get VAULT_IO_WRITE_IOPS)"
  [ -n "$dev1" ] || die "VAULT_IO_DEVICE is empty; set it to the disk under VAULT_DATA_ROOT"
  # Work out the services from the base files only, so a stale override never breaks parsing.
  files="$(env_get COMPOSE_FILE | tr ':' '\n' | grep -v '^io-limits.generated.yml$' | grep -v '^$' | sed 's/^/-f /' | paste -sd' ' -)"
  local svcs
  svcs="$(cd "$DEPLOY_DIR" && clean_env $DOCKER compose --env-file "$ENV_FILE" $files config --services 2>&1)" || die "docker compose could not read the vault files: $svcs"
  [ -n "$svcs" ] || die "docker compose listed no vault services"
  {
    echo "# Written by install.sh or switch-copy2.sh on $(date -u +%Y-%m-%dT%H:%MZ). Do not edit; edit .env and rerun."
    echo "services:"
    for svc in $svcs; do
      case "$svc" in vault-tunnel) continue ;; vault-place-2) dev="$dev2" ;; *) dev="$dev1" ;; esac
      [ -n "$dev" ] || continue
      cat <<YML
  $svc:
    blkio_config:
      device_read_bps: [{ path: "$dev", rate: $rb }]
      device_write_bps: [{ path: "$dev", rate: $wb }]
      device_read_iops: [{ path: "$dev", rate: $ri }]
      device_write_iops: [{ path: "$dev", rate: $wi }]
YML
    done
  } > "$out.tmp"
  mv "$out.tmp" "$out"
  case ":$(env_get COMPOSE_FILE):" in *":io-limits.generated.yml:"*) ;; *) env_set COMPOSE_FILE "$(env_get COMPOSE_FILE):io-limits.generated.yml" ;; esac
}

# The node's data disks: its checkout's data folder and Docker's own folder (Postgres
# volumes and images live there). Docker Desktop keeps that folder inside its own VM,
# so it is skipped when it does not exist on this machine.
node_disk_paths() {
  local nd="${TIP_NODE_DIR:-}" dr
  [ -n "$nd" ] && [ -d "$nd" ] && echo "$nd/data"
  dr="$($DOCKER info -f '{{.DockerRootDir}}' 2>/dev/null)"
  [ -n "$dr" ] && [ -d "$dr" ] && echo "$dr"
  return 0
}

# Refuses (returns 1) when the vault, filled to its budget, would leave any node data disk
# under MIN_NODE_FREE_PCT free, or would push its own disk past the critical alert line.
#   check_disk_budget <budget bytes> <vault root> [<vault root> ...]
MIN_NODE_FREE_PCT=30
check_disk_budget() {
  local budget="$1"; shift
  local rc=0 seen="" p dv t u a reserve r after crit used_after dr_dev
  crit="${VAULT_ALERT_CRIT_PCT:-85}"
  dr_dev=""; p="$($DOCKER info -f '{{.DockerRootDir}}' 2>/dev/null)"; [ -n "$p" ] && [ -d "$p" ] && dr_dev="$(dev_of "$p")"
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    dv="$(dev_of "$p")"; case " $seen " in *" $dv "*) continue ;; esac; seen="$seen $dv"
    read -r t u a < <(disk_kb "$p")
    reserve=0
    # The image and capped logs land on Docker's disk: about 300 MB.
    [ "$dv" = "$dr_dev" ] && reserve=$((300 * 1024))
    for r in "$@"; do [ "$(dev_of "$r")" = "$dv" ] && reserve=$((reserve + budget / 1024)); done
    after=$(( (a - reserve) * 100 / (u + a) ))
    if [ "$after" -lt "$MIN_NODE_FREE_PCT" ]; then
      fail "node disk under $p would have $after% free with the vault at its budget (needs $MIN_NODE_FREE_PCT%). Use a separate disk or a smaller VAULT_DISK_BUDGET"
      rc=1
    else ok "node disk under $p keeps $after% free with the vault at its budget"; fi
  done < <(node_disk_paths)
  seen=""
  for r in "$@"; do
    dv="$(dev_of "$r")"; case " $seen " in *" $dv "*) continue ;; esac; seen="$seen $dv"
    read -r t u a < <(disk_kb "$r")
    used_after=$(( (u + budget / 1024) * 100 / (u + a) ))
    if [ "$used_after" -ge "$crit" ]; then fail "the vault disk under $r would be $used_after% used at its budget (critical at $crit%)"; rc=1
    else ok "the vault disk under $r would be $used_after% used at its budget"; fi
  done
  return $rc
}

# Makes a vault folder owned by the vault uid, mode 700. Docker Desktop (macOS) maps
# ownership itself, so local tests keep the user's ownership there.
make_vault_dir() {
  local d="$1"
  if [ -d "$d" ] && [ "$(uname -s)" = Darwin ]; then return 0; fi
  if [ "$(uname -s)" = Darwin ]; then mkdir -p "$d"; chmod 700 "$d"; return 0; fi
  as_root mkdir -p "$d"
  as_root chown "${VAULT_UID:-10100}:${VAULT_GID:-10100}" "$d"
  as_root chmod 700 "$d"
}

# Waits until every named container reports healthy, up to $2 seconds.
wait_healthy() {
  local names="$1" limit="${2:-180}" waited=0 n s pending
  while :; do
    pending=""
    for n in $names; do
      s="$($DOCKER inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$n" 2>/dev/null || echo missing)"
      [ "$s" = healthy ] || pending="$pending $n($s)"
    done
    [ -z "$pending" ] && return 0
    [ "$waited" -ge "$limit" ] && { fail "not healthy after ${limit}s:$pending"; return 1; }
    sleep 5; waited=$((waited + 5))
  done
}

# Container names for the services in the current COMPOSE_FILE and profiles.
service_containers() {
  local s
  for s in $(active_services); do
    case "$s" in
      vault-place) echo tip-vault-place ;; vault-place-2) echo tip-vault-place-2 ;;
      vault-audit) echo tip-vault-audit ;; vault-keylog) echo tip-vault-keylog ;;
      vault-witness) echo tip-vault-witness ;; vault-backup) echo tip-vault-backup ;;
    esac
  done
}

# Checks one place's storage settings and fills its budget. $1 is "" for copy 1 or "COPY2_".
# fs: the budget defaults to VAULT_DISK_BUDGET. s3 and azure: bucket or container, and a budget,
# must be set (the place counts what it keeps in the bucket against it).
check_place_store() {
  local p="$1" store bk v k budget_key="VAULT_${1}PLACE_BUDGET_BYTES"
  store="$(env_get "VAULT_${p}STORE")"; store="${store:-fs}"
  local need=()
  case "$store" in
    fs) ;;
    s3) need=("VAULT_${p}S3_BUCKET" "VAULT_${p}S3_REGION") ;;
    azure)
      need=("VAULT_${p}AZURE_CONTAINER")
      v="$(env_get "VAULT_${p}AZURE_CONNECTION_STRING")"; case "$v" in ''|*'<'*) v="" ;; esac
      [ -n "$v" ] || need+=("VAULT_${p}AZURE_ACCOUNT_URL") ;;
    *) die "VAULT_${p}STORE must be fs, s3 or azure (got $store)" ;;
  esac
  for k in ${need[@]+"${need[@]}"}; do v="$(env_get "$k")"; case "$v" in ''|*'<'*) die "VAULT_${p}STORE=$store: fill $k in $ENV_FILE first" ;; esac; done
  bk="$(env_get "$budget_key")"
  if [ -z "$bk" ]; then
    [ "$store" = fs ] || die "VAULT_${p}STORE=$store: set $budget_key in $ENV_FILE (the most this place may keep in its bucket, in bytes)"
    bk="$(to_bytes "$(env_get VAULT_DISK_BUDGET)")" || die "VAULT_DISK_BUDGET is not a size"
    env_set "$budget_key" "$bk"
    ok "$budget_key set to VAULT_DISK_BUDGET ($bk bytes)"
  fi
  case "$bk" in ''|*[!0-9]*|0) die "$budget_key must be a whole number of bytes above 0" ;; esac
  v="$(env_get "VAULT_${p}PLACE_BUDGET_START_BYTES")"
  if [ -n "$v" ]; then
    case "$v" in *[!0-9]*|0) die "VAULT_${p}PLACE_BUDGET_START_BYTES must be a whole number of bytes above 0, or empty" ;; esac
    [ "$v" -le "$bk" ] || die "VAULT_${p}PLACE_BUDGET_START_BYTES is above $budget_key"
  fi
  v="$(env_get VAULT_NODE_ORG)"
  if [ -n "$v" ]; then printf '%s' "$v" | grep -Eq '^tip://id/[A-Z]{2}-[0-9a-f]{16}$' || die "VAULT_NODE_ORG must be the organization's TIP-ID, or empty"; fi
  ok "copy $([ -n "$p" ] && echo 2 || echo 1) stores on $store with a budget of $bk bytes"
}

# The audit service's operations switch for copy 2 (scripts/copy2-switch.js, run in the vault
# image on the vault network, the token on stdin). $1 is on, off or status. Prints the switch
# as JSON. Returns 2 when no URL or token is configured, 1 when the call fails.
ops_url() {
  local u="${VAULT_OPS_URL:-}"
  [ -n "$u" ] || case ":${COMPOSE_FILE:-}:" in *node-control*) u=http://vault-audit:7670 ;; esac
  echo "$u"
}
copy2_ops() {
  local u; u="$(ops_url)"
  { [ -n "$u" ] && [ -n "${VAULT_OPS_TOKEN:-}" ]; } || return 2
  printf '%s' "$VAULT_OPS_TOKEN" | $DOCKER run --rm -i --network tip-vault-net --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true -u "${VAULT_UID:-10100}:${VAULT_GID:-10100}" "$VAULT_IMAGE" \
    node scripts/copy2-switch.js "$1" "$u" "$VAULT_PLACE_ID" "$VAULT_COPY2_PLACE_ID"
}
