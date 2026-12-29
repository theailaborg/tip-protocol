#!/bin/bash
# Two checkouts with the same test network: node 2.10.1 (before) and this branch (after).
# The certificate window is 300 rounds here (4,500 on mainnet), so a run takes minutes, not hours.
# usage: prepare.sh <new folder>
set -euo pipefail
W=${1:?name a new folder}; mkdir "$W"; W=$(cd "$W" && pwd); R=$(git rev-parse --show-toplevel)
git -C "$R" worktree add -q --detach "$W/before" a3623a262c426cf109f685ed1bb23e41f8b86cd7
git -C "$R" worktree add -q --detach "$W/after" "$(git -C "$R" rev-parse HEAD)"
sed -i 's/"gc_depth": 500/"gc_depth": 200/' "$W/before/genesis-data/genesis-config.json"
(cd "$W/before" && npm install --no-audit --no-fund --loglevel=error && cp .env.example .env && npm run -s seed:local > "$W/seed.log" 2>&1) || { tail -20 "$W/seed.log"; exit 1; }
ln -s "$W/before/node_modules" "$W/after/node_modules"
cp -r "$W/before/.env" "$W/before/node2-env" "$W/before/node3-env" "$W/after/"
cp -r "$W/before/genesis-data/." "$W/after/genesis-data/"
grep -h '"gc_depth"' "$W"/*/genesis-data/genesis.json
