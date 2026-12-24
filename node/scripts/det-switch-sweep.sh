#!/usr/bin/env bash
# Seed sweep for the switch from an older release that ran the deterministic
# commit rule without parent-bound batches (tests/helpers/det-switch.js).
#
#   OLD_REPO=/path/to/old/checkout node/scripts/det-switch-sweep.sh OUT_DIR [SEED_FROM] [SEED_TO] [SHARDS] [VARIANTS] [NODES]
#
# Runs tests/consensus/deterministic-commit-switch.test.js in SHARDS parallel
# jest processes (seeds split between them), one JSON line per run in
# OUT_DIR/runs-*.jsonl, then prints the summary
# (scripts/det-switch-sweep-report.js). Exit status 1 when any run failed.
set -euo pipefail
OUT="${1:?usage: OLD_REPO=... det-switch-sweep.sh OUT_DIR [SEED_FROM] [SEED_TO] [SHARDS] [VARIANTS] [NODES]}"
: "${OLD_REPO:?set OLD_REPO to a checkout of the older release}"
FROM="${2:-1}"
TO="${3:-50}"
SHARDS="${4:-8}"
VARS="${5:-}"
NODES="${6:-3,6,7}"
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
    env OLD_REPO="$OLD_REPO" SWITCH_SEED_FROM="$a" SWITCH_SEED_TO="$b" SWITCH_NODES="$NODES" SWITCH_VARIANTS="$VARS" \
      SWITCH_OUT="$OUT/runs-$k.jsonl" SWITCH_NO_BINDING="${SWITCH_NO_BINDING:-}" \
      node --experimental-vm-modules ../node_modules/.bin/jest --runInBand --forceExit --silent \
      tests/consensus/deterministic-commit-switch > "$OUT/shard-$k.log" 2>&1 || true
  ) &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
node "$HERE/scripts/det-switch-sweep-report.js" "$OUT"
