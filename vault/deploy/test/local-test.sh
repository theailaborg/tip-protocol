#!/usr/bin/env bash
# End-to-end test of the node deployment kit on a developer machine with Docker (made on
# macOS with Docker Desktop). Never run on a node machine. It uses its own .env, its own
# image name and a stand-in node container, and removes everything it made at the end.
#
#   bash vault/deploy/test/local-test.sh            run, then clean up
#   KEEP=1 bash vault/deploy/test/local-test.sh     leave the stack up for a look
#   bash vault/deploy/test/local-test.sh --clean    remove what a KEEP=1 run left
set -uo pipefail
T="$(cd "$(dirname "$0")" && pwd -P)"
D="$(cd "$T/.." && pwd -P)"
# Outside the build context, in a folder Docker Desktop shares by default.
RUN="${VAULT_TEST_RUN:-${TMPDIR:-/tmp}/tip-vault-deploy-test}"; RUN="${RUN%/}"
export VAULT_ENV_FILE="$RUN/env"
IMG=tip-vault-localtest:0.1.0
STANDIN=tip-node-standin
# The disk caps file is written next to the compose files; remove it after, unless it was there before.
IOFILE_WAS_THERE=0; [ -f "$(dirname "$0")/../io-limits.generated.yml" ] && IOFILE_WAS_THERE=1
PASS=0; FAILN=0; RESULTS=()
pass() { PASS=$((PASS + 1)); RESULTS+=("PASS  $*"); printf 'PASS  %s\n' "$*"; }
flunk() { FAILN=$((FAILN + 1)); RESULTS+=("FAIL  $*"); printf 'FAIL  %s\n' "$*"; }
step() { printf '\n---- %s\n' "$*"; }
# shellcheck source=../lib.sh
. "$D/lib.sh"

cleanup() {
  [ "${KEEP:-0}" = 1 ] && { echo "KEEP=1: stack left up; clean with: bash $T/local-test.sh --clean"; return; }
  step "cleanup"
  for c in $(vault_containers); do docker rm -f "$c" >/dev/null 2>&1; done
  docker rm -f "$STANDIN" >/dev/null 2>&1
  docker network rm tip-vault-net >/dev/null 2>&1
  docker image rm -f "$IMG" tip-vault-localtest:rollback >/dev/null 2>&1
  docker volume rm -f tip-vault-iotest >/dev/null 2>&1
  docker rm -f tip-vault-s3mock-test tip-vault-s3place-test >/dev/null 2>&1
  [ -d "$RUN/node-mnt" ] && hdiutil detach "$RUN/node-mnt" -quiet >/dev/null 2>&1
  rm -rf "$RUN"
  [ "$IOFILE_WAS_THERE" = 1 ] || rm -f "$D/io-limits.generated.yml"
  [ -e "$RUN" ] && echo "cleanup left $RUN" || echo "removed $RUN, the test containers, network, volume and images"
}
if [ "${1:-}" = --clean ]; then KEEP=0; cleanup; exit 0; fi
trap cleanup EXIT

docker info >/dev/null 2>&1 || { echo "Docker is not running"; exit 1; }
rm -rf "$RUN"; mkdir -p "$RUN"/{vault,vault2,secrets,config,smoke,prom,node-on-main}

step "stand-in node: its data on a small disk image with plenty free, so the 30% rule passes"
if [ "$(uname -s)" = Darwin ]; then
  hdiutil create -quiet -size 256m -type SPARSE -fs HFS+ -volname tipnodestandin "$RUN/node" &&
  hdiutil attach -quiet -nobrowse -mountpoint "$RUN/node-mnt" "$RUN/node.sparseimage" || { echo "hdiutil failed"; exit 1; }
  NODE_DIR="$RUN/node-mnt/tip-protocol"
else NODE_DIR="$RUN/node/tip-protocol"; fi
mkdir -p "$NODE_DIR/data" "$NODE_DIR/genesis-data/backups"
echo "stand-in key file, never mounted by the vault" > "$NODE_DIR/genesis-data/backups/node.tip.json"
docker run -d --name "$STANDIN" --health-cmd true --health-interval 2s -v "$NODE_DIR/data:/app/data" \
  -v "$NODE_DIR/genesis-data/backups:/app/genesis-data/backups:ro" alpine:latest sleep 3600 >/dev/null
for _ in $(seq 1 15); do [ "$(docker inspect -f '{{.State.Health.Status}}' $STANDIN)" = healthy ] && break; sleep 1; done

step "image and test identity"
docker build -q -t "$IMG" "$D/.." >/dev/null && pass "image builds from vault/Dockerfile" || { flunk "image build"; exit 1; }
docker run --rm -u 10100:10100 -v "$RUN/smoke:/smoke" -v "$T:/app/deploy-test:ro" "$IMG" node deploy-test/smoke.mjs prepare /smoke

step "write the test .env"
(umask 077; cp "$D/env.example" "$VAULT_ENV_FILE")
places='[{"id":"test-place-1","url":"http://vault-place:7600","region":"us-e","country":"United States","domain":"lab-cloud-a","org":"the-ai-lab","label":"Test place 1","account":"t-1"},{"id":"test-place-2","url":"http://vault-place-2:7600","region":"us-w","country":"United States","domain":"lab-cloud-b","org":"the-ai-lab","label":"Test place 2","account":"t-2"}]'
echo "$places" > "$RUN/config/places.json"
for kv in "VAULT_IMAGE=$IMG" "VAULT_COPY2_DATA_ROOT=$RUN/vault2/place-2" "TIP_NODE_DIR=$NODE_DIR" "TIP_NODE_CONTAINER=$STANDIN" \
  "VAULT_DISK_BUDGET=1g" "VAULT_IO_DEVICE=/dev/vda" "VAULT_IO_DEVICE_2=/dev/vda" "VAULT_PLACE_ID=test-place-1" "VAULT_REGION=us-e" \
  "VAULT_DOMAIN=lab-cloud-a" "VAULT_IDENTITY_URL=https://identity.invalid" "VAULT_COPY2_PLACE_ID=test-place-2" "VAULT_COPY2_REGION=us-w" \
  "VAULT_COPY2_DOMAIN=lab-cloud-b" "VAULT_SECRETS_DIR=$RUN/secrets" "VAULT_CONFIG_DIR=$RUN/config" \
  "VAULT_WITNESS_URLS=http://vault-witness:7690" "VAULT_AUDIT_EVERY_MS=0" "VAULT_TEST_DIR=$RUN" "VAULT_TEXTFILE_DIR=$RUN/prom" \
  "VAULT_STORE=fs" "VAULT_COPY2_STORE=fs" "VAULT_COPY2_AZURE_CONNECTION_STRING="; do
  env_set "${kv%%=*}" "${kv#*=}"
done

step "refusals"
env_set VAULT_DATA_ROOT "$NODE_DIR/data/vault"
out="$("$D/install.sh" --roles place --make-keys 2>&1)"; echo "$out" | tail -1
echo "$out" | grep -q "overlaps the node" && pass "install refuses a vault folder inside the node's folder" || flunk "inside-node refusal"
env_set VAULT_DATA_ROOT "$RUN/vault"
env_set VAULT_DISK_BUDGET 100t
out="$("$D/install.sh" --roles place --make-keys 2>&1)"; echo "$out" | grep -E "FAIL" | head -2
echo "$out" | grep -q "refusing: the disk rule" && pass "install refuses a budget that would break the disk rules" || flunk "disk budget refusal"
env_set VAULT_DISK_BUDGET 1g
# The stand-in node on the Mac's main disk: under 30% free there means a refusal.
used_main="$(disk_used_pct "$RUN/node-on-main")"
env_set TIP_NODE_DIR "$RUN/node-on-main"
out="$("$D/install.sh" --roles place --make-keys 2>&1)"
if [ "$used_main" -gt 70 ]; then
  echo "$out" | grep -qE "below 30%|would have [0-9]+% free" && pass "install refuses when the node disk has under 30% free (main disk $used_main% used)" || flunk "30% node disk refusal"
else echo "main disk only $used_main% used; 30% refusal not exercised"; fi
env_set TIP_NODE_DIR "$NODE_DIR"
docker ps -a --filter label=org.theailab.tip-vault=1 --format '{{.Names}}' | grep -q . && flunk "a refused install left containers" || pass "refused installs started nothing"

step "install place + control (keys made by --make-keys)"
env_set COMPOSE_FILE "docker-compose.node-place.yml:docker-compose.node-control.yml:test/compose.local-test.yml"
if "$D/install.sh" --make-keys; then pass "install place + control"; else flunk "install place + control"; exit 1; fi
ls -l "$RUN/secrets" | sed 1d | awk '{print "      " $1, $NF}'

step "rerun install with the witness on (idempotent)"
logpub="$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).sig_pub)' "$RUN/secrets/vault-log-key.json")"
env_set VAULT_LOG_PUB "$logpub"; env_set COMPOSE_PROFILES witness
cp_before="$(docker inspect -f '{{.Id}}' tip-vault-place)"
if "$D/install.sh" --make-keys; then pass "second install run adds the witness"; else flunk "second install run"; fi
[ "$(docker inspect -f '{{.Id}}' tip-vault-place)" = "$cp_before" ] && pass "rerun left the running place untouched" || echo "note: place was recreated on rerun"
docker image inspect tip-vault-localtest:rollback >/dev/null 2>&1 && pass "previous image kept as :rollback" || flunk "rollback tag"

step "limits as Docker applied them"
printf '%-18s %5s %6s %5s %5s %4s %4s %3s %4s %-12s %-6s %s\n' container cpus mem swap pids shr oom ro init user caps blkio_write
for c in tip-vault-place tip-vault-audit tip-vault-keylog tip-vault-witness; do
  oom="$(docker exec "$c" sh -c 'cat /proc/$(pidof node | cut -d" " -f1)/oom_score_adj' 2>/dev/null)"
  docker inspect -f '{{.Name}} {{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.HostConfig.PidsLimit}} {{.HostConfig.CpuShares}} OOM {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.Init}} {{.Config.User}} {{.HostConfig.CapDrop}} {{range .HostConfig.BlkioDeviceWriteBps}}{{.Path}}={{.Rate}}{{end}}/{{range .HostConfig.BlkioDeviceWriteIOps}}{{.Rate}}iops{{end}}' "$c" |
    sed "s/ OOM / ${oom:-?} /" |
    awk '{printf "%-18s %5.2f %5dM %4dM %5s %4s %4s %3s %4s %-12s %-6s %s\n", substr($1,2), $2/1e9, $3/1048576, $4/1048576, $5, $6, $7, ($8=="true"?"yes":"NO"), ($9=="true"?"yes":"no"), $10, $11, $12}'
  [ "$oom" = 500 ] || ok_oom=0
done
[ "${ok_oom:-1}" = 1 ] && pass "every vault node process runs with oom_score_adj 500" || flunk "oom_score_adj"
ok_limits=1
for c in tip-vault-place tip-vault-audit tip-vault-keylog tip-vault-witness; do
  read -r ro priv mem swp cpu nbw ndrop < <(docker inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.Privileged}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.HostConfig.NanoCpus}} {{len .HostConfig.BlkioDeviceWriteBps}} {{.HostConfig.CapDrop}}' "$c")
  [ "$ro $priv $ndrop" = "true false [ALL]" ] && [ "$mem" -gt 0 ] && [ "$mem" = "$swp" ] && [ "$cpu" -gt 0 ] && [ "$nbw" -gt 0 ] || { ok_limits=0; echo "  $c: ro=$ro priv=$priv mem=$mem swap=$swp cpu=$cpu blkio=$nbw drop=$ndrop"; }
done
[ "$ok_limits" = 1 ] && pass "every vault container: read-only, unprivileged, no swap, CPU cap, disk caps, cap_drop ALL" || flunk "limits"
docker inspect -f '{{json .HostConfig.PortBindings}}' tip-vault-place tip-vault-audit | grep -q '"HostIp":"0.0.0.0"' && flunk "a port is public" || pass "ports bound to 127.0.0.1 only"
mounts="$(for c in $(vault_containers); do docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' "$c"; done)"
echo "$mounts" | grep -q "$NODE_DIR" && flunk "a vault container mounts a node folder" || pass "no vault container mounts any node folder or key file"
[ "$(docker inspect -f '{{range $n, $v := .NetworkSettings.Networks}}{{$n}} {{end}}' $STANDIN)" = "bridge " ] && pass "node stand-in is not on tip-vault-net" || flunk "node network separation"

step "health from the host (loopback)"
for u in 7600/v1/vault/health 7670/v1/coord/health 7680/v1/dir/checkpoint; do
  code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$u")"
  [ "$code" -lt 500 ] 2>/dev/null && pass "GET :$u -> $code" || flunk "GET :$u -> $code"
done
wait_healthy "tip-vault-place tip-vault-audit tip-vault-keylog tip-vault-witness" 60 && pass "Docker health: all healthy" || flunk "Docker health"

step "new settings: memory brake from the cgroup, place budget, operations token"
h="$(curl -s http://127.0.0.1:7600/v1/vault/health)"
echo "      $(echo "$h" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const h=JSON.parse(s);console.log("brake max_rss", h.brake.max_rss, "storage", JSON.stringify(h.storage))})')"
mem="$(docker inspect -f '{{.HostConfig.Memory}}' tip-vault-place)"
[ "$(echo "$h" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>process.stdout.write(String(JSON.parse(s).brake.max_rss)))')" = "$(( mem * 8 / 10 ))" ] && pass "the place's memory brake is 80% of its cgroup memory cap ($(( mem * 8 / 10 )) bytes)" || flunk "brake from cgroup"
docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' tip-vault-place tip-vault-audit | grep -q '^VAULT_BRAKE_RSS_BYTES=.' && flunk "a brake override is set" || pass "no brake override in any container"
[ "$(echo "$h" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>process.stdout.write(String(JSON.parse(s).storage.budget_bytes)))')" = "$(to_bytes 1g)" ] && pass "install set the fs place's budget to VAULT_DISK_BUDGET" || flunk "place budget"
[ -n "$(env_get VAULT_OPS_TOKEN)" ] && [ "$(env_get VAULT_OPS_TOKEN_SHA256)" = "$(printf '%s' "$(env_get VAULT_OPS_TOKEN)" | shasum -a 256 | cut -d' ' -f1)" ] && pass "install made the operations token and gave the audit service its hash" || flunk "operations token"
ops() { curl -s -H "x-tip-vault-ops: $(env_get VAULT_OPS_TOKEN)" http://127.0.0.1:7670/v1/coord/ops; }
ops | grep -q '"second_copy":true' && pass "the audit service takes the operations token (two copies on)" || flunk "ops endpoint: $(ops)"
docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' tip-vault-audit | grep -q '^VAULT_COPIES=2$' && pass "the audit service runs with VAULT_COPIES=2" || flunk "VAULT_COPIES"

step "the examples: copy 1 on S3 Standard, copy 2 on a cool tier"
cp "$VAULT_ENV_FILE" "$RUN/env.cloud"
grep -E '^VAULT_(COPY2_)?(STORE|S3_[A-Z_]+|AZURE_[A-Z_]+)=' "$D/env.example" | while IFS= read -r l; do ENV_FILE="$RUN/env.cloud" env_set "${l%%=*}" "${l#*=}"; done
cfg="$(cd "$D" && clean_env docker compose --env-file "$RUN/env.cloud" -f docker-compose.node-place.yml --profile copy2 config --format json 2>/dev/null)"
want='vault-place VAULT_STORE=s3 VAULT_S3_STORAGE_CLASS=STANDARD vault-place-2 VAULT_STORE=azure VAULT_AZURE_TIER=Cold'
got="$(echo "$cfg" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const c=JSON.parse(s).services;const e=(n)=>c[n].environment;process.stdout.write(["vault-place","VAULT_STORE="+e("vault-place").VAULT_STORE,"VAULT_S3_STORAGE_CLASS="+e("vault-place").VAULT_S3_STORAGE_CLASS,"vault-place-2","VAULT_STORE="+e("vault-place-2").VAULT_STORE,"VAULT_AZURE_TIER="+e("vault-place-2").VAULT_AZURE_TIER].join(" "))})' 2>&1)"
[ "$got" = "$want" ] && pass "env.example renders copy 1 on S3 STANDARD and copy 2 on Azure Cold" || flunk "store examples: $got"
ENV_FILE="$RUN/env.cloud" env_set VAULT_COPY2_STORE s3
got="$(cd "$D" && clean_env docker compose --env-file "$RUN/env.cloud" -f docker-compose.node-place.yml --profile copy2 config --format json 2>/dev/null | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>process.stdout.write(JSON.parse(s).services["vault-place-2"].environment.VAULT_S3_STORAGE_CLASS))')"
[ "$got" = GLACIER_IR ] && pass "copy 2 on S3 defaults to GLACIER_IR" || flunk "copy 2 S3 class: $got"
out="$(VAULT_ENV_FILE="$RUN/env.cloud" bash -c ". '$D/lib.sh'; load_env; check_place_store ''" 2>&1)"
echo "$out" | grep -q "fill VAULT_S3_BUCKET" && pass "install refuses copy 1 on S3 while the bucket is a placeholder" || flunk "S3 placeholder refusal: $out"
rm -f "$RUN/env.cloud"

step "smoke: store and read a file on copy 1"
smoke() { docker run --rm -u 10100:10100 --network tip-vault-net -v "$RUN/smoke:/smoke" -v "$T:/app/deploy-test:ro" "$IMG" node deploy-test/smoke.mjs run /smoke "$1" "$2"; }
out="$(smoke http://vault-place:7600 test-place-1 2>&1)"; echo "$out" | tail -2
echo "$out" | grep -q "SMOKE OK" && pass "copy 1 stores and reads back a 1.5 MB file" || flunk "smoke copy 1"

step "hardening probes"
docker exec tip-vault-place sh -c 'touch /app/x' 2>/dev/null && flunk "root filesystem is writable" || pass "root filesystem refuses writes"
[ "$(docker exec tip-vault-place id -u)" = 10100 ] && pass "runs as uid 10100" || flunk "uid"
docker exec tip-vault-place node -e 'const a=[];for(;;)a.push(Buffer.alloc(16<<20,1))' >/dev/null 2>&1; rc=$?
[ "$rc" = 137 ] && pass "a process that grabs memory is killed at the cap (exit 137)" || flunk "memory cap (exit $rc)"
docker exec tip-vault-place sh -c 'for i in $(seq 1 400); do sleep 30 & done; wait' >/dev/null 2>&1 &
sleep 3; n="$(docker inspect -f '{{.State.Pid}}' tip-vault-place >/dev/null; docker stats --no-stream --format '{{.PIDs}}' tip-vault-place)"
[ "${n:-999}" -le 256 ] && pass "process count held at the cap ($n of 256)" || flunk "pids cap ($n)"
docker exec tip-vault-place sh -c 'pkill sleep' >/dev/null 2>&1; wait 2>/dev/null
sleep 2; wait_healthy tip-vault-place 60 && pass "place stays healthy after the probes" || flunk "place health after probes"
# Disk caps: a throwaway container with the same flags, writing to the VM disk the caps name.
docker volume create tip-vault-iotest >/dev/null
mbps="$(docker run --rm --device-write-bps /dev/vda:40mb -v tip-vault-iotest:/d alpine:latest sh -c 's=$(date +%s); dd if=/dev/zero of=/d/f bs=1M count=200 conv=fsync 2>/dev/null; e=$(date +%s); echo $((200 / (e - s + (e==s))))')"
[ -n "$mbps" ] && [ "$mbps" -le 48 ] && pass "a 40 MB/s write cap holds on /dev/vda (measured about $mbps MB/s for 200 MB)" || flunk "disk write cap (measured ${mbps:-?} MB/s)"

step "copy 2 on, smoke, off"
if "$D/switch-copy2.sh" on; then pass "copy 2 turned on"; else flunk "copy 2 on"; fi
o="$(ops)"; echo "$o" | grep -q '"second_copy":true' && ! echo "$o" | grep -q 'test-place' && pass "audit service: copy 2's place takes copies" || flunk "ops after on: $o"
[ "$(curl -s http://127.0.0.1:7601/v1/vault/health | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>process.stdout.write(String(JSON.parse(s).storage.budget_bytes)))')" = "$(to_bytes 1g)" ] && pass "copy 2 has its own budget" || flunk "copy 2 budget"
out="$(smoke http://vault-place-2:7600 test-place-2 2>&1)"; echo "$out" | tail -1
echo "$out" | grep -q "SMOKE OK" && pass "copy 2 stores and reads back a file" || flunk "smoke copy 2"
"$D/switch-copy2.sh" off && pass "copy 2 turned off" || flunk "copy 2 off"
o="$(ops)"; echo "      $o"
echo "$o" | grep -q '"standby":\["test-place-2"\]' && echo "$o" | grep -q '"second_copy_off_for":\["test-place-1"\]' && pass "audit service: copy 2's place on standby, copy 1's files want one copy" || flunk "ops after off: $o"
tok="$(env_get VAULT_OPS_TOKEN)"; env_set VAULT_OPS_TOKEN wrong-token
out="$("$D/switch-copy2.sh" on 2>&1)"; rc=$?
[ "$rc" != 0 ] && echo "$out" | grep -q "did not take the switch" && pass "a refused switch is reported (exit $rc)" || flunk "refused switch: $out"
env_set VAULT_OPS_TOKEN "$tok"
"$D/switch-copy2.sh" off >/dev/null 2>&1 || flunk "copy 2 off again"
docker inspect tip-vault-place-2 >/dev/null 2>&1 && flunk "copy 2 container still there" || pass "copy 2 container removed"
[ -n "$(ls -A "$RUN/vault2/place-2" 2>/dev/null)" ] && pass "copy 2 data kept after off" || flunk "copy 2 data"
"$D/switch-copy2.sh" status
[ "$(docker inspect -f '{{.State.Health.Status}}' tip-vault-place)" = healthy ] && pass "copy 1 untouched by the switch" || flunk "copy 1 after switch"

step "copy 1 on S3: the image's S3 connector against S3Mock (emulator only)"
S3IMG="${VAULT_TEST_S3MOCK_IMAGE:-adobe/s3mock:4.7.0}"
docker run -d --name tip-vault-s3mock-test "$S3IMG" >/dev/null
# The place shares S3Mock's network namespace, so the emulator is on 127.0.0.1 (the connectors
# take plain http only on loopback). Emulator-only keys; nothing here is a real credential.
# Waits for the emulator and makes the bucket (S3Mock takes unsigned requests).
docker run --rm --network container:tip-vault-s3mock-test "$IMG" node -e 'const go=async(k)=>{for(;k>0;k--){try{const r=await fetch("http://127.0.0.1:9090/tip-vault-kit",{method:"PUT"});if(r.status<500)return;}catch{}await new Promise(r=>setTimeout(r,1000));}process.exit(1)};go(90)' || flunk "S3Mock did not start"
docker run -d --name tip-vault-s3place-test --network container:tip-vault-s3mock-test -u 10100:10100 --read-only --tmpfs /tmp \
  --memory 512m --memory-swap 512m --cap-drop ALL -v "$RUN/smoke/ids.json:/config/ids.json:ro" \
  -e VAULT_PORT=7600 -e VAULT_HOST=127.0.0.1 -e VAULT_DATA_DIR=/tmp/place -e VAULT_PLACE_ID=test-place-s3 -e VAULT_REGION=us-e -e VAULT_DOMAIN=lab-cloud-a \
  -e VAULT_IDENTITY_FILE=/config/ids.json -e VAULT_PLACE_BUDGET_BYTES=104857600 -e VAULT_STORE=s3 -e VAULT_S3_ENDPOINT=http://127.0.0.1:9090 \
  -e VAULT_S3_FORCE_PATH_STYLE=1 -e VAULT_S3_REGION=us-east-1 -e VAULT_S3_BUCKET=tip-vault-kit -e VAULT_S3_STORAGE_CLASS=STANDARD \
  -e AWS_ACCESS_KEY_ID=emulator -e AWS_SECRET_ACCESS_KEY=emulator-secret "$IMG" node server/gateway.js >/dev/null
out=""; for _ in $(seq 1 30); do out="$(docker run --rm -u 10100:10100 --network container:tip-vault-s3mock-test -v "$RUN/smoke:/smoke" -v "$T:/app/deploy-test:ro" "$IMG" node deploy-test/smoke.mjs run /smoke http://127.0.0.1:7600 test-place-s3 2>&1)" && break; sleep 2; done
echo "$out" | tail -1
echo "$out" | grep -q "SMOKE OK" && pass "a place in the vault image stores and reads a file on S3 (S3Mock)" || { flunk "smoke on S3"; docker logs tip-vault-s3place-test 2>&1 | tail -5; }
n="$(docker run --rm --network container:tip-vault-s3mock-test "$IMG" node -e 'fetch("http://127.0.0.1:9090/tip-vault-kit?list-type=2").then(r=>r.text()).then(t=>process.stdout.write(String((t.match(/<Key>vault\/test-place-s3\/data\//g)||[]).length)))')"
[ "${n:-0}" -ge 1 ] && pass "the stored file is one data object in the bucket ($n)" || flunk "data objects in the bucket: ${n:-?}"
docker rm -f tip-vault-s3place-test tip-vault-s3mock-test >/dev/null 2>&1

step "pause and resume (the lever for a slow node)"
"$D/pause.sh" --throttle | tail -2
thr="$(docker inspect -f '{{.HostConfig.NanoCpus}}' tip-vault-place)"
[ "$thr" -gt 0 ] && [ "$thr" -lt 200000000 ] && pass "throttle cut the place to $(awk -v n="$thr" 'BEGIN{print n/1e9}') CPU live" || flunk "throttle ($thr)"
"$D/pause.sh" >/dev/null
[ -z "$(docker ps --filter label=org.theailab.tip-vault=1 -q)" ] && pass "pause stopped every vault container" || flunk "pause"
[ "$(docker inspect -f '{{.State.Health.Status}}' $STANDIN)" = healthy ] && pass "node stand-in still running and healthy" || flunk "node after pause"
"$D/pause.sh" --resume >/dev/null; rc=$?
cpu="$(docker inspect -f '{{.HostConfig.NanoCpus}}' tip-vault-place)"
[ "$rc" = 0 ] && [ "$cpu" = 500000000 ] && pass "resume restored the caps from .env and health" || flunk "resume (exit $rc, place cpu $cpu)"

step "disk alerts"
"$D/disk-alert.sh"; rc=$?
echo "exit $rc"; cat "$RUN/prom/tip_vault_disk.prom"
grep -q '^tip_vault_disk_alert_level{target="vault"' "$RUN/prom/tip_vault_disk.prom" && pass "disk-alert.sh writes the textfile metrics" || flunk "textfile metrics"
out="$(VAULT_ALERT_WARN_PCT=1 VAULT_ALERT_CRIT_PCT=2 "$D/disk-alert.sh" --quiet)"; rc=$?
[ "$rc" = 2 ] && echo "$out" | grep -q CRITICAL && pass "critical level fires (exit 2) when the line is crossed" || flunk "critical alert path"

step "preflight after install"
"$D/preflight.sh" && pass "preflight passes with the vault running" || flunk "preflight after install"

step "uninstall keeps data; --purge needs the typed phrase"
"$D/uninstall.sh" >/dev/null
[ -z "$(vault_containers)" ] && pass "uninstall removed every vault container" || flunk "uninstall containers"
[ "$(docker inspect -f '{{.State.Health.Status}}' $STANDIN)" = healthy ] && pass "node stand-in untouched by uninstall" || flunk "node after uninstall"
[ -n "$(ls -A "$RUN/vault/place")" ] && pass "vault data kept" || flunk "data kept"
echo "wrong words" | "$D/uninstall.sh" --purge >/dev/null 2>&1
[ -n "$(ls -A "$RUN/vault/place")" ] && pass "--purge without the phrase deletes nothing" || flunk "purge guard"
echo "delete vault data on $(hostname)" | "$D/uninstall.sh" --purge >/dev/null 2>&1
[ ! -e "$RUN/vault/place" ] && [ ! -e "$RUN/vault2/place-2" ] && pass "--purge with the phrase deletes only the vault folders" || flunk "purge"
[ -f "$NODE_DIR/genesis-data/backups/node.tip.json" ] && [ -f "$RUN/secrets/vault-audit-key.json" ] && pass "node key file and vault keys still there after purge" || flunk "files kept after purge"

printf '\n==== %d passed, %d failed\n' "$PASS" "$FAILN"
[ "$FAILN" = 0 ]
