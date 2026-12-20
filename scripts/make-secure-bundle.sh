#!/usr/bin/env bash
# Build the encrypted half of a partner bundle.
#
#   ./make-secure-bundle.sh generated/<partner> [OrgFolderName]
# Accepts either a generated/<partner>/ dir (org/ + node/ auto-staged into
# delivery names, plus genesis.json if the folder holds one) or a pre-assembled flat dir.
#
# One encrypted zip (AES-256) holding the whole partner folder. Attach the zip,
# send the password over a separate channel. node.env carries live credentials
# (TIP_CLASSIFIER_KEY, TIP_METRICS_TOKEN), so nothing here goes out in the clear.
#
#
# ZipCrypto (`zip -e`) is deliberately not used: it is broken against a
# known-plaintext attack, and a leaked node key cannot be rotated today (#257).
set -euo pipefail

PARTNER="${1:-}"
[ -n "$PARTNER" ] || { echo "usage: $0 <path/to/partner-dir> [OrgFolderName]" >&2; exit 1; }
[ -d "$PARTNER" ] || { echo "no such partner dir: $PARTNER" >&2; exit 1; }

# Name of the folder the partner sees after extracting.
ORG="${2:-$(basename "$PARTNER")}"

# Homebrew ships 7-Zip as 7zz; Ubuntu's 7zip package ships it as 7z.
SEVENZIP=$(command -v 7zz || command -v 7z) || { echo "7-Zip missing: brew install sevenzip (Mac) or sudo apt-get install -y 7zip (Ubuntu)" >&2; exit 1; }

# Outputs live next to the partner dir (typically under gitignored my-notes),
# NEVER next to this script: a repo checkout must not accumulate credential zips.
# All partner zips collect in one deliveries/ directory beside the partner dirs.
BASE="$(cd "$(dirname "$PARTNER")" && pwd)"
OUT="$BASE/deliveries"
mkdir -p "$OUT"
ZIP="$OUT/${ORG}-credentials.zip"
rm -f "$ZIP"

# Password: 20 chars from an unambiguous alphabet, grouped for reading aloud.
# Bounded head first, then cut: piping /dev/urandom straight into head SIGPIPEs
# the upstream filter, which pipefail turns into a failed run.
PASS=$(head -c 4096 /dev/urandom | LC_ALL=C tr -dc 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789' \
       | cut -c1-20 | sed 's/.\{4\}/&-/g; s/-$//')

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/$ORG"

# Two input layouts:
#   generated/<partner>/ with org/ + node/ subdirs (from register-org/node.js)
#     -> auto-staged into delivery names based on what is available
#   flat dir already holding node.env / NODE-KEY__ / ORG-IDENTITY__ / genesis
#     -> copied as-is (legacy layout, still supported)
missing=""
if [ -d "$PARTNER/org" ] || [ -d "$PARTNER/node" ]; then
  # node side: env + node key
  envf=$(ls "$PARTNER"/node/*.env 2>/dev/null | head -1)
  nkey=$(ls "$PARTNER"/node/tip-node-*.tip.json 2>/dev/null | head -1)
  okey=$(ls "$PARTNER"/org/*.tip.json 2>/dev/null | head -1)
  [ -n "$envf" ] && cp "$envf" "$STAGE/$ORG/node.env"           || missing="$missing node.env"
  [ -n "$nkey" ] && cp "$nkey" "$STAGE/$ORG/NODE-KEY__$(basename "$nkey")" || missing="$missing node-key"
  # The organization key normally goes by VP link (org-key-handover.js), so its absence is not a gap.
  [ -n "$okey" ] && cp "$okey" "$STAGE/$ORG/ORG-IDENTITY__$(basename "$okey")"
  [ -f "$PARTNER/README.md" ] && cp "$PARTNER/README.md" "$STAGE/$ORG/README.md"
  # Mainnet bundles carry no genesis: the partner's clone already has it. A test
  # bundle ships the test genesis that staff place in the partner folder.
  [ -f "$PARTNER/genesis.json" ] && cp "$PARTNER/genesis.json" "$STAGE/$ORG/genesis.json" && echo "  genesis.json included (test bundle)"
  [ -n "$missing" ] && echo "  WARNING: not in this bundle:$missing" >&2
  # nothing sensitive at all -> refuse, an empty bundle helps nobody
  [ -z "$envf$nkey$okey" ] && { echo "no credentials found under $PARTNER/{org,node}" >&2; exit 1; }
  # secret-fill reminders: the generator leaves these empty on purpose (runbook 5.2)
  if [ -n "$envf" ]; then
    grep -qE "^TIP_CLASSIFIER_KEY=.+" "$STAGE/$ORG/node.env" || echo "  WARNING: TIP_CLASSIFIER_KEY is empty in node.env" >&2
    grep -qE "^TIP_METRICS_TOKEN=.+"  "$STAGE/$ORG/node.env" || echo "  WARNING: TIP_METRICS_TOKEN is empty in node.env" >&2
    grep -qE "^TIP_METRICS_TOKEN=certtest" "$STAGE/$ORG/node.env" && echo "  WARNING: TIP_METRICS_TOKEN is a TEST-network token" >&2
  fi
else
  cp -R "$PARTNER"/. "$STAGE/$ORG/"
  for pat in "node.env" "NODE-KEY__*.tip.json" "ORG-IDENTITY__*.tip.json" "genesis.json" "README.md"; do
    compgen -G "$STAGE/$ORG/$pat" >/dev/null \
      || { echo "missing from bundle: $pat" >&2; exit 1; }
  done
fi

# The README is written naming mainnet; same strings as scripts/partner-readme.js.
if [ -f "$STAGE/$ORG/genesis.json" ] && [ -f "$STAGE/$ORG/README.md" ]; then
  sed 's/^Network: TIP production (mainnet)$/Network: TIP test network (the genesis.json in this bundle)/' \
    "$STAGE/$ORG/README.md" > "$STAGE/README.tmp" && mv "$STAGE/README.tmp" "$STAGE/$ORG/README.md"
fi

( cd "$STAGE" && "$SEVENZIP" a -tzip -mem=AES256 -p"$PASS" -bso0 -bsp0 "$ZIP" "$ORG" >/dev/null )
chmod 600 "$ZIP"

# Append-only: a rebuild invalidates the password already sent, so keep the old
# rows rather than overwriting, and record the checksum to prove which archive
# a given password belongs to.
LOG="$BASE/ZIP-PASSWORDS.md"
# ALWAYS log: a console-only password is unrecoverable the moment the terminal
# clears, and the zip with it. Create the log on first use.
[ -f "$LOG" ] || printf '# Zip passwords, local record only, never commit or attach\n' > "$LOG"
grep -q '^## Build log$' "$LOG" || printf '\n## Build log\n' >> "$LOG"
printf '\n- `%s`  %s  password `%s`  sha256 `%s`\n' \
  "$(date '+%Y-%m-%d %H:%M %Z')" "$ORG" "$PASS" \
  "$(shasum -a 256 "$ZIP" | cut -c1-16)" >> "$LOG"
chmod 600 "$LOG"

echo
echo "  zip      : $ZIP"
echo "  password : $PASS"
echo
echo "  Extracts to $ORG/ :"
( cd "$STAGE/$ORG" && ls -1 | sed 's/^/    /' )
echo
echo "  Attach the zip. Send the password by phone or Signal, never in the same thread."
echo
