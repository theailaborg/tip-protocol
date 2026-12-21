#!/usr/bin/env bash
# Check the image on its own loopback interface with no external peers.
set -euo pipefail

image=${1:?image required}
version=${2:?version required}
container=$(docker run -d --network none -e DB_DRIVER=sqlite "$image")
trap 'docker rm -fv "$container" >/dev/null' EXIT

if [[ $(docker exec "$container" id -u) != 1001 ]]; then
  echo "Expected the tipnode user (uid 1001)" >&2
  exit 1
fi

for ((attempt = 1; attempt <= 60; attempt++)); do
  if health=$(docker exec "$container" wget -q -T 3 -O - http://127.0.0.1:4000/health); then
    jq -e --arg version "$version" '
      .data | .status == "ok" and .version == $version and
        (.dag_count | type == "number" and . >= 1)
    ' <<<"$health"
    exit 0
  fi
  sleep 2
done

echo "The node did not return a healthy response" >&2
exit 1
