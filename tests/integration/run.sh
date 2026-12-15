#!/usr/bin/env bash
# End-to-end checks on WordPress + MariaDB and the concurrent-write measurement.
# Writes eval/reports/concurrency.json. Requires Docker. Usage: bash tests/integration/run.sh
set -euo pipefail
cd "$(dirname "$0")"
PHP="${PHP:-php}"
BASE="http://127.0.0.1:8090"
dc() { docker compose -p tal-it "$@"; }
wp() { dc run --rm -T cli "$@"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
[ -n "${KEEP:-}" ] || trap 'dc down -v >/dev/null 2>&1 || true' EXIT

dc up -d db wordpress
for _ in $(seq 1 60); do curl -fs -o /dev/null "$BASE/wp-login.php" 2>/dev/null && break || sleep 2; done
for _ in $(seq 1 30); do wp core is-installed 2>/dev/null && break; wp core install --url="$BASE" --title=Audit --admin_user=admin --admin_password=admin --admin_email=admin@example.test --skip-email >/dev/null 2>&1 && break || sleep 2; done
wp plugin activate tamper-evident-audit-log >/dev/null
WPV=$(wp core version)
T=wp_audit_log
q() { wp db query "$1" --skip-column-names; }

echo "checks:"
[ "$(q "SELECT event FROM $T ORDER BY id LIMIT 1")" = "audit_log_enabled" ] || fail "activation not recorded"
echo " - activation is recorded"
wp user create eve eve@example.test --role=subscriber >/dev/null
wp user set-role eve administrator >/dev/null
q "SELECT severity FROM $T WHERE event='role_changed' ORDER BY id DESC LIMIT 1" | grep -q critical || fail "promotion to administrator not recorded as critical"
echo " - user creation and promotion to administrator are recorded (critical)"
wp option update admin_email attacker@example.test >/dev/null 2>&1 || true
q "SELECT COUNT(*) FROM $T WHERE event='option_changed' AND object_id='admin_email'" | grep -q 1 || fail "admin_email change not recorded"
echo " - a change of admin_email is recorded"
curl -s -o /dev/null -d 'log=nobody&pwd=bad&wp-submit=Log+In' "$BASE/wp-login.php"
q "SELECT details FROM $T WHERE event='login_failed' ORDER BY id DESC LIMIT 1" | grep -q nobody || fail "failed login not recorded"
echo " - a failed login is recorded with the attempted username"
wp audit-log verify >/dev/null || fail "verify fails on an untouched log"
echo " - wp audit-log verify passes on the untouched log"
q "UPDATE $T SET details='{\"from\":[\"subscriber\"],\"to\":\"subscriber\"}' WHERE event='role_changed'" >/dev/null
if wp audit-log verify >/dev/null 2>&1; then fail "verify missed an edited entry"; fi
echo " - an entry edited in the database is detected"
wp plugin deactivate tamper-evident-audit-log >/dev/null && wp plugin activate tamper-evident-audit-log >/dev/null
q "SELECT COUNT(*) FROM $T WHERE event='audit_log_disabled'" | grep -q 1 || fail "deactivation not recorded"
echo " - deactivating the plugin is itself recorded"

N=40
declare -A RES
for MODE in locked naive; do
  q "TRUNCATE $T" >/dev/null
  wp option delete tal_genesis tal_anchors >/dev/null 2>&1 || true
  wp option update tal_append_mode "$MODE" >/dev/null
  "$PHP" concurrent-logins.php "$BASE" "$N" >/dev/null
  ENTRIES=$(q "SELECT COUNT(*) FROM $T")
  PROBLEMS=$(wp audit-log verify 2>&1 | grep -c "^Warning:" || true)
  echo " - $MODE: $ENTRIES entries, $PROBLEMS chain problems"
  RES[$MODE]="{\"entries\":$ENTRIES,\"problems\":$PROBLEMS}"
done
mkdir -p ../../eval/reports
printf '{"wp":"%s","requests":%d,"modes":{"locked":%s,"naive":%s}}\n' "$WPV" "$N" "${RES[locked]}" "${RES[naive]}" > ../../eval/reports/concurrency.json
[ "$(echo "${RES[locked]}" | "$PHP" -r 'echo json_decode(stream_get_contents(STDIN),true)["problems"];')" = "0" ] || fail "the locked append forked the chain"
echo "integration: all checks passed"
