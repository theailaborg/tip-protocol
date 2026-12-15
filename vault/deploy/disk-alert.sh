#!/usr/bin/env bash
# Disk alerts for the vault and the TIP node on this machine: warning at 70% used,
# critical at 85% (VAULT_ALERT_WARN_PCT, VAULT_ALERT_CRIT_PCT in .env).
#
#   ./disk-alert.sh            print one line per disk; exit 0 ok, 1 warning, 2 critical
#   ./disk-alert.sh --quiet    print only warnings and criticals (for cron)
#
# Each warning or critical also goes to syslog (tag tip-vault-disk). When VAULT_TEXTFILE_DIR
# is set, it writes tip_vault_disk.prom there for the node_exporter textfile collector, so
# Prometheus can alert with monitoring/vault-disk-alerts.rules.yml.
set -uo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
load_env
QUIET=0; [ "${1:-}" = --quiet ] && QUIET=1
W="${VAULT_ALERT_WARN_PCT:-70}"; C="${VAULT_ALERT_CRIT_PCT:-85}"

# target|path pairs; one line per disk (a disk shared by two targets is reported once per target).
targets=()
case "${VAULT_DATA_ROOT:-}" in ''|*'<'*) ;; *) targets+=("vault|$VAULT_DATA_ROOT") ;; esac
case ",${COMPOSE_PROFILES:-}," in *,copy2,*) case "${VAULT_COPY2_DATA_ROOT:-}" in ''|*'<'*) ;; *) targets+=("vault-copy2|$VAULT_COPY2_DATA_ROOT") ;; esac ;; esac
while IFS= read -r p; do [ -n "$p" ] && targets+=("node|$p"); done < <(node_disk_paths 2>/dev/null)

worst=0; prom_used=""; prom_lvl=""
for t in ${targets[@]+"${targets[@]}"}; do
  name="${t%%|*}"; path="${t#*|}"
  [ -e "$(existing_parent "$path")" ] || continue
  used="$(disk_used_pct "$path")" || continue
  read -r tot _ avail < <(disk_kb "$path")
  if [ "$used" -ge "$C" ]; then lvl=2; word=CRITICAL
  elif [ "$used" -ge "$W" ]; then lvl=1; word=WARNING
  else lvl=0; word=ok; fi
  [ "$lvl" -gt "$worst" ] && worst=$lvl
  msg="$word $name disk $used% used ($(awk -v a="$avail" -v t="$tot" 'BEGIN{printf "%.1f GB free of %.1f GB", a/1048576, t/1048576}')) at $path"
  if [ "$lvl" -gt 0 ] || [ "$QUIET" = 0 ]; then echo "$msg"; fi
  if [ "$lvl" -gt 0 ] && command -v logger >/dev/null 2>&1; then
    logger -t tip-vault-disk -p "user.$([ $lvl = 2 ] && echo crit || echo warning)" "$msg" 2>/dev/null || true
  fi
  esc_path="$(printf '%s' "$path" | sed 's/["\\]/\\&/g')"
  prom_used="${prom_used}tip_vault_disk_used_percent{target=\"$name\",path=\"$esc_path\"} $used"$'\n'
  prom_lvl="${prom_lvl}tip_vault_disk_alert_level{target=\"$name\",path=\"$esc_path\"} $lvl"$'\n'
done

if [ -n "${VAULT_TEXTFILE_DIR:-}" ] && [ -d "$VAULT_TEXTFILE_DIR" ]; then
  f="$VAULT_TEXTFILE_DIR/tip_vault_disk.prom"
  {
    echo "# HELP tip_vault_disk_used_percent Percent used of the disk under a vault or node data folder."
    echo "# TYPE tip_vault_disk_used_percent gauge"
    printf '%s' "$prom_used"
    echo "# HELP tip_vault_disk_alert_level 0 ok, 1 warning (>= $W%), 2 critical (>= $C%)."
    echo "# TYPE tip_vault_disk_alert_level gauge"
    printf '%s' "$prom_lvl"
  } > "$f.$$" && mv "$f.$$" "$f"
fi
exit "$worst"
