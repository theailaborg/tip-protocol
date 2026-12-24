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

# Backups of the audit service and the key log (SPEC sections 25 and 25a), only where they are on.
prom_backup=""
if [ -n "${VAULT_BACKUP_PUB:-}" ] && case ":${COMPOSE_FILE:-}:" in *node-control*) true ;; *) false ;; esac; then
  for t in "audit 7670/v1/coord/health" "keylog 7680/v1/dir/health"; do
    n="${t%% *}"; b="$(curl -fsS -m 10 "http://127.0.0.1:${t#* }" 2>/dev/null | sed -n 's/.*"backup":"\([a-z]*\)".*/\1/p')"
    if [ "$b" = ok ]; then late=0; [ "$QUIET" = 1 ] || echo "ok $n backup"
    else
      late=1; [ "$worst" -ge 1 ] || worst=1; msg="WARNING $n backup is ${b:-unknown, the service did not answer}"; echo "$msg"
      if command -v logger >/dev/null 2>&1; then logger -t tip-vault-disk -p user.warning "$msg" 2>/dev/null || true; fi
    fi
    prom_backup="${prom_backup}tip_vault_backup_late{service=\"$n\"} $late"$'\n'
  done
fi

if [ -n "${VAULT_TEXTFILE_DIR:-}" ] && [ -d "$VAULT_TEXTFILE_DIR" ]; then
  f="$VAULT_TEXTFILE_DIR/tip_vault_disk.prom"
  {
    echo "# HELP tip_vault_disk_used_percent Percent used of the disk under a vault or node data folder."
    echo "# TYPE tip_vault_disk_used_percent gauge"
    printf '%s' "$prom_used"
    echo "# HELP tip_vault_disk_alert_level 0 ok, 1 warning (>= $W%), 2 critical (>= $C%)."
    echo "# TYPE tip_vault_disk_alert_level gauge"
    printf '%s' "$prom_lvl"
    if [ -n "$prom_backup" ]; then
      echo "# HELP tip_vault_backup_late 1 when no backup of the service reached storage in time."
      echo "# TYPE tip_vault_backup_late gauge"
      printf '%s' "$prom_backup"
    fi
  } > "$f.$$" && mv "$f.$$" "$f"
fi
exit "$worst"
