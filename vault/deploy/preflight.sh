#!/usr/bin/env bash
# Checks a TIP node machine before and after the vault is installed. Changes nothing.
#   ./preflight.sh            all checks; exit 1 when any check fails
# Reads .env in this folder (or VAULT_ENV_FILE). Run install.sh first to make one.
set -uo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
load_env

FAILS=0; WARNS=0
bad()  { fail "$*"; FAILS=$((FAILS + 1)); }
soft() { warn "$*"; WARNS=$((WARNS + 1)); }

NODE_CT="${TIP_NODE_CONTAINER:-tip-node}"
NODE_DIR="${TIP_NODE_DIR:-}"

info "TIP Vault preflight on $(hostname)"

# 1. Docker and Compose versions
if ! $DOCKER info >/dev/null 2>&1; then bad "Docker is not reachable (tried: $DOCKER)"; echo; exit 1; fi
DV="$($DOCKER version -f '{{.Server.Version}}' 2>/dev/null)"
CV="$($DOCKER compose version --short 2>/dev/null | sed 's/^v//')"
ver_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }
if ver_ge "${DV:-0}" 20.10; then ok "Docker $DV"; else bad "Docker $DV is older than 20.10"; fi
if [ -n "$CV" ] && ver_ge "$CV" 2.10; then ok "Compose $CV"; else bad "Docker Compose v2.10 or newer is needed (found '${CV:-none}')"; fi
CG="$($DOCKER info -f '{{.CgroupVersion}}' 2>/dev/null)"
if [ "$CG" = "2" ]; then ok "cgroup v2 (disk caps also cover buffered writes)"
else soft "cgroup v$CG: disk caps only cover direct writes; buffered writes are not throttled"; fi

# 2. The TIP node is running and healthy
if $DOCKER inspect "$NODE_CT" >/dev/null 2>&1; then
  ST="$($DOCKER inspect -f '{{.State.Status}}' "$NODE_CT")"
  HS="$($DOCKER inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$NODE_CT")"
  if [ "$ST" = running ] && [ "$HS" = healthy ]; then ok "node container $NODE_CT is running and healthy"
  else bad "node container $NODE_CT is $ST, health $HS. Fix the node first; never add load to a sick node"; fi
else bad "no node container named $NODE_CT (set TIP_NODE_CONTAINER)"; fi

# 3. Paths: the vault never shares a folder with the node
DOCKER_ROOT="$($DOCKER info -f '{{.DockerRootDir}}' 2>/dev/null)"
# Docker Desktop keeps its folder inside its own VM; only a real folder here is checked.
[ -d "$DOCKER_ROOT" ] || { soft "Docker's folder $DOCKER_ROOT is not on this machine's filesystem (Docker Desktop); skipped"; DOCKER_ROOT=""; }
NODE_PATHS=()
[ -n "$NODE_DIR" ] && [ -d "$NODE_DIR" ] && NODE_PATHS+=("$NODE_DIR")
[ -n "$NODE_DIR" ] && [ ! -d "$NODE_DIR" ] && soft "TIP_NODE_DIR $NODE_DIR does not exist here"
if $DOCKER inspect "$NODE_CT" >/dev/null 2>&1; then
  while IFS= read -r m; do [ -n "$m" ] && NODE_PATHS+=("$m"); done < <($DOCKER inspect -f '{{range .Mounts}}{{.Source}}{{"\n"}}{{end}}' "$NODE_CT")
fi
VAULT_PATHS=()
for k in VAULT_DATA_ROOT VAULT_COPY2_DATA_ROOT VAULT_SECRETS_DIR VAULT_CONFIG_DIR; do
  v="${!k:-}"; case "$v" in ''|*'<'*) continue ;; esac
  case "$v" in /*) ;; *) bad "$k must be an absolute path (got $v)"; continue ;; esac
  VAULT_PATHS+=("$k=$v")
done
for kv in ${VAULT_PATHS[@]+"${VAULT_PATHS[@]}"}; do
  k="${kv%%=*}"; v="${kv#*=}"; clash=""
  for np in ${NODE_PATHS[@]+"${NODE_PATHS[@]}"} "$DOCKER_ROOT"; do [ -n "$np" ] && paths_overlap "$v" "$np" && clash="$np"; done
  if [ -n "$clash" ]; then bad "$k $v overlaps the node's $clash"; else ok "$k is apart from every node folder"; fi
done

# 4. Disks: the node's data disks keep at least 30 percent free
pct_free() { echo $((100 - $(disk_used_pct "$1"))); }
NODE_DISKS=()
while IFS= read -r d; do [ -n "$d" ] && NODE_DISKS+=("$d"); done < <(node_disk_paths)
SEEN=""
for d in ${NODE_DISKS[@]+"${NODE_DISKS[@]}"}; do
  [ -e "$(existing_parent "$d")" ] || continue
  dv="$(dev_of "$d" 2>/dev/null)"; case " $SEEN " in *" $dv "*) continue ;; esac; SEEN="$SEEN $dv"
  f="$(pct_free "$d" 2>/dev/null)"
  if [ -z "$f" ]; then soft "could not read free space for $d"
  elif [ "$f" -lt "$MIN_NODE_FREE_PCT" ]; then bad "node disk under $d has $f% free, below $MIN_NODE_FREE_PCT%"
  else ok "node disk under $d has $f% free"; fi
done
if [ -n "${VAULT_DATA_ROOT:-}" ] && [ "${VAULT_DATA_ROOT#<}" = "$VAULT_DATA_ROOT" ]; then
  vdev="$(dev_of "$VAULT_DATA_ROOT")"; used="$(disk_used_pct "$VAULT_DATA_ROOT")"
  same=""; for d in ${NODE_DISKS[@]+"${NODE_DISKS[@]}"}; do [ "$(dev_of "$d" 2>/dev/null)" = "$vdev" ] && same="$d"; done
  if [ -n "$same" ]; then soft "vault data shares a disk with the node ($same). A separate disk is safer; the 30% rule still holds"
  else ok "vault data is on its own disk"; fi
  a="${VAULT_ALERT_WARN_PCT:-70}"; c="${VAULT_ALERT_CRIT_PCT:-85}"
  if [ "$used" -ge "$c" ]; then bad "vault disk is $used% used (critical at $c%)"
  elif [ "$used" -ge "$a" ]; then soft "vault disk is $used% used (warning at $a%)"
  else ok "vault disk is $used% used"; fi
fi

# 5. Memory and CPU: the caps leave the node room
SERVICES="$(active_services)"
mem_sum=0; cpu_sum_m=0
for s in $SERVICES; do
  case "$s" in
    vault-place|vault-place-2) m="${VAULT_PLACE_MEM:-512m}"; c="${VAULT_PLACE_CPUS:-0.5}" ;;
    vault-audit) m="${VAULT_CONTROL_MEM:-512m}"; c="${VAULT_CONTROL_CPUS:-0.5}" ;;
    vault-keylog|vault-witness|vault-backup) m="${VAULT_SMALL_MEM:-256m}"; c="${VAULT_SMALL_CPUS:-0.25}" ;;
    vault-tunnel) m=128m; c=0.25 ;;
    *) continue ;;
  esac
  mem_sum=$((mem_sum + $(to_bytes "$m"))); cpu_sum_m=$((cpu_sum_m + $(awk -v c="$c" 'BEGIN{printf "%d", c*1000}')))
done
if [ -r /proc/meminfo ]; then
  total=$(awk '/^MemTotal:/{print $2*1024}' /proc/meminfo); avail=$(awk '/^MemAvailable:/{print $2*1024}' /proc/meminfo)
else total="$($DOCKER info -f '{{.MemTotal}}')"; avail=""; fi
ncpu="$(getconf _NPROCESSORS_ONLN 2>/dev/null || $DOCKER info -f '{{.NCPU}}')"
mb() { echo $(( $1 / 1048576 )); }
if [ "$mem_sum" -gt 0 ]; then
  if [ $((mem_sum * 4)) -gt "$total" ]; then soft "vault memory caps $(mb $mem_sum) MB are over a quarter of $(mb "$total") MB"
  else ok "vault memory caps $(mb $mem_sum) MB of $(mb "$total") MB"; fi
  if [ -n "$avail" ]; then
    running_vault=0
    for ct in $(vault_containers); do
      [ "$($DOCKER inspect -f '{{.State.Running}}' "$ct")" = true ] && running_vault=$((running_vault + $($DOCKER inspect -f '{{.HostConfig.Memory}}' "$ct")))
    done
    left=$((avail + running_vault - mem_sum))
    if [ "$left" -lt 1073741824 ]; then bad "with the vault at its caps, under 1 GB of memory would stay free ($(mb "$avail") MB available now)"
    else ok "memory left for the node with the vault at its caps: $(mb $left) MB"; fi
  fi
  if [ $((cpu_sum_m * 4)) -gt $((ncpu * 1000)) ]; then soft "vault CPU caps $(awk -v m=$cpu_sum_m 'BEGIN{print m/1000}') are over a quarter of $ncpu CPUs"
  else ok "vault CPU caps $(awk -v m=$cpu_sum_m 'BEGIN{print m/1000}') of $ncpu CPUs"; fi
fi

# 6. Ports: every vault port listens on loopback only
listeners() {
  if command -v ss >/dev/null 2>&1; then ss -ltnH 2>/dev/null | awk '{print $4}'
  elif command -v lsof >/dev/null 2>&1; then lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $9}'
  fi
}
L="$(listeners)"; pub=""
for p in $VAULT_HOST_PORTS; do
  while IFS= read -r a; do
    case "$a" in *":$p") case "$a" in 127.0.0.1:*|'[::1]':*|localhost:*) ;; *) pub="$pub $a" ;; esac ;; esac
  done <<< "$L"
done
for ct in $(vault_containers); do
  while IFS= read -r ip; do case "$ip" in ''|127.0.0.1|::1) ;; *) pub="$pub $ct:$ip" ;; esac
  done < <($DOCKER inspect -f '{{range $p, $b := .HostConfig.PortBindings}}{{range $b}}{{.HostIp}}{{"\n"}}{{end}}{{end}}' "$ct")
done
if [ -n "$pub" ]; then bad "vault ports reachable from outside the machine:$pub"; else ok "vault ports are on loopback only"; fi

# 7. Networks and mounts of running vault containers
if $DOCKER network inspect tip-vault-net >/dev/null 2>&1; then
  if $DOCKER network inspect -f '{{range .Containers}}{{.Name}} {{end}}' tip-vault-net | grep -qw "$NODE_CT"; then bad "the node container is attached to tip-vault-net"
  else ok "tip-vault-net holds no node container"; fi
fi
for ct in $(vault_containers); do
  nets="$($DOCKER inspect -f '{{range $n, $v := .NetworkSettings.Networks}}{{$n}} {{end}}' "$ct")"
  for n in $nets; do [ "$n" = tip-vault-net ] || bad "$ct is attached to network $n"; done
  while IFS= read -r src; do
    [ -n "$src" ] || continue
    for np in ${NODE_PATHS[@]+"${NODE_PATHS[@]}"}; do paths_overlap "$src" "$np" && bad "$ct mounts $src, which overlaps the node's $np"; done
  done < <($DOCKER inspect -f '{{range .Mounts}}{{.Source}}{{"\n"}}{{end}}' "$ct")
  [ "$($DOCKER inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.Privileged}}' "$ct")" = "true false" ] || bad "$ct is not read-only or is privileged"
done
[ -n "$(vault_containers)" ] && ok "checked networks, mounts and root filesystem of: $(vault_containers | paste -sd' ' -)"

# 8. The identity read replica is not this machine's node
case "${VAULT_IDENTITY_URL:-}" in
  ''|*'<'*) soft "VAULT_IDENTITY_URL is not set yet" ;;
  *localhost*|*127.0.0.1*|*host.docker.internal*|*"$NODE_CT"*|*'[::1]'*) bad "VAULT_IDENTITY_URL points at this machine; use a read replica, never the local validator" ;;
  *) ok "identity lookups go to a remote read replica" ;;
esac

# 9. .env is private and complete
if [ -f "$ENV_FILE" ]; then
  perm="$(stat -c %a "$ENV_FILE" 2>/dev/null || stat -f %Lp "$ENV_FILE")"
  [ "$perm" = 600 ] && ok ".env is mode 600" || bad ".env is mode $perm; run chmod 600 $ENV_FILE"
  left="$(grep -E '^[A-Z0-9_]+=.*<' "$ENV_FILE" | cut -d= -f1 | paste -sd' ' -)"
  [ -z "$left" ] && ok ".env has no placeholders left" || soft "placeholders still in .env: $left"
else soft "no .env yet; install.sh writes it"; fi

echo
if [ "$FAILS" -gt 0 ]; then fail "$FAILS check(s) failed, $WARNS warning(s)"; exit 1; fi
ok "all checks passed, $WARNS warning(s)"
