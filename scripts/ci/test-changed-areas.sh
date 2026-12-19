#!/usr/bin/env bash
# Moving code into docs must still run the tests for its old path.
set -euo pipefail
selector=$(cd "$(dirname "$0")" && pwd)/changed-areas.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git init -q "$tmp"
cd "$tmp"
git config diff.renames true
mkdir -p examples/agentic-provenance docs
echo 'print("demo")' > examples/agentic-provenance/demo.py
git add .
before=$(git write-tree)

check_move() {
  git mv "$1" "$2"
  local after
  after=$(git write-tree)
  git diff --name-status "$before" "$after" | grep '^R100'
  GITHUB_OUTPUT="$tmp/result" bash "$selector" "$before" "$after"
  grep -qx "examples=$3" "$tmp/result" || {
    echo "Expected examples=$3 for $1 -> $2" >&2
    exit 1
  }
  before=$after
  rm "$tmp/result"
}

check_move examples/agentic-provenance/demo.py docs/demo.py true
check_move docs/demo.py docs/example.py false
