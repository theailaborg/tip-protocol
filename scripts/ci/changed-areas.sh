#!/usr/bin/env bash
set -euo pipefail

run_all() {
  for area in node examples vault image; do echo "$area=true"; done | tee -a "$GITHUB_OUTPUT"
  exit 0
}
# Count a move as a deletion and an addition so both areas are checked.
# Git quotes newlines in paths. If the diff fails, run everything.
files=$(git diff --no-renames --name-only "${1:-HEAD^1}" "${2:-HEAD}") || run_all
# Skip work only when every changed file sits inside one area that
# nothing else depends on. Any other change runs every job.
only() { ! grep -qvE "$1" <<< "$files"; }
node=false examples=false vault=false image=false
if only '^docs/|\.md$'; then
  :
elif only '^vault/|\.md$'; then
  vault=true
elif only '^examples/agentic-provenance/|\.md$'; then
  examples=true
else
  run_all
fi
{
  echo "node=$node"
  echo "examples=$examples"
  echo "vault=$vault"
  echo "image=$image"
} | tee -a "$GITHUB_OUTPUT"
