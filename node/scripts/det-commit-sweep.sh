#!/usr/bin/env bash
# Seed sweep for the deterministic commit rule (tests/helpers/det-scenarios.js).
#
#   node/scripts/det-commit-sweep.sh OUT_DIR [SEED_FROM] [SEED_TO] [SHARDS] [SCENARIOS] [NODES]
#
# Runs tests/consensus/deterministic-commit-scenarios.test.js in SHARDS
# parallel jest processes (seeds split between them), every scenario on six
# and seven nodes by default, one JSON line per run in OUT_DIR/runs-*.jsonl,
# then prints the summary (scripts/det-commit-sweep-report.js). Exit status 1
# when any run failed. Needs the repo's node_modules (run from anywhere).
set -euo pipefail
OUT="${1:?usage: det-commit-sweep.sh OUT_DIR [SEED_FROM] [SEED_TO] [SHARDS] [SCENARIOS] [NODES]}"
FROM="${2:-1}"
TO="${3:-50}"
SHARDS="${4:-8}"
SCEN="${5:-}"
NODES="${6:-6,7}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$OUT"
rm -f "$OUT"/runs-*.jsonl "$OUT"/shard-*.log
TOTAL=$((TO - FROM + 1))
PER=$(( (TOTAL + SHARDS - 1) / SHARDS ))
pids=()
for ((k = 0; k < SHARDS; k++)); do
  a=$((FROM + k * PER)); b=$((a + PER - 1)); [ "$b" -gt "$TO" ] && b=$TO
  [ "$a" -gt "$TO" ] && break
  (
    cd "$HERE"
    env DET_SEED_FROM="$a" DET_SEED_TO="$b" DET_NODES="$NODES" DET_SCENARIOS="$SCEN" \
      DET_SWEEP_OUT="$OUT/runs-$k.jsonl" \
      node --experimental-vm-modules ../node_modules/.bin/jest --runInBand --forceExit --silent \
      tests/consensus/deterministic-commit-scenarios > "$OUT/shard-$k.log" 2>&1 || true
  ) &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
node "$HERE/scripts/det-commit-sweep-report.js" "$OUT"
