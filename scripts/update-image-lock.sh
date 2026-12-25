#!/usr/bin/env bash
# Writes node/image-lock.json, the exact library versions the node image installs.
# Run it after a dependency in package.json or node/package.json changes, or to take
# newer library releases on purpose, then review the diff and run the tests.
set -euo pipefail
cd "$(dirname "$0")/.."
image=$(sed -n 's/^FROM \(node:[^ ]*\) AS build$/\1/p' Dockerfile)
docker run --rm -i -v "$PWD:/src:ro" "$image" sh -c '
  mkdir -p /b/node && cp /src/package.json /b/ && cp -r /src/node/package.json /src/node/vendor /b/node/ && cd /b
  npm install --package-lock-only --ignore-scripts --no-audit --no-fund >&2
  cat package-lock.json' > node/image-lock.json.new
mv node/image-lock.json.new node/image-lock.json
