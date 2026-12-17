#!/bin/sh
# Mac side of the integration. Run: sudo ./install-agent.sh
# Idempotent: it checks each step, walks you through the ones macOS requires a person to
# approve, and verifies the result. Re-run it any time to check the setup.
set -eu
cd "$(dirname "$0")"
O=/Library/Ossec
SANTACTL=/usr/local/bin/santactl
LOG=/var/db/santa/santa.log

[ "$(id -u)" = 0 ] || { echo "Run with sudo."; exit 1; }
[ -x "$SANTACTL" ] || { echo "Santa is not installed. Get it from https://northpole.dev, then re-run."; exit 1; }
[ -f "$O/etc/ossec.conf" ] || { echo "The Wazuh agent is not installed/enrolled. Do that, then re-run."; exit 1; }

as_user() { sudo -u "${SUDO_USER:-root}" "$@"; }
status() { "$SANTACTL" status 2>&1; }
wait_for() { # <what we are waiting for> <shell test>; polls for up to 5 minutes
  printf '   waiting for %s ' "$1"; i=0
  until sh -c "$2" >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -le 60 ] || { echo " timed out. Finish the step above and re-run."; exit 1; }
    printf .; sleep 5
  done
  echo " ok"
}

echo "1/4 Santa running"
if ! status | grep -q 'Log Type'; then
  echo "   macOS needs you to approve Santa (only a person or an MDM can):"
  echo "   System Settings > General > Login Items & Extensions > Endpoint Security Extensions: turn on Santa"
  echo "   System Settings > Privacy & Security > Full Disk Access: turn on Santa"
  wait_for "the Santa daemon" "$SANTACTL status 2>&1 | grep -q 'Log Type'"
fi

echo "2/4 Santa logging JSON (configuration profile)"
if ! status | grep -q 'Log Type.*json'; then
  as_user open agent/santa.mobileconfig && sleep 2
  as_user open "x-apple.systempreferences:com.apple.Profiles-Settings.extension" || true
  echo "   In the window that opened: double-click 'Santa → Wazuh telemetry', click Install."
  wait_for "the profile" "$SANTACTL status 2>&1 | grep -q 'Log Type.*json'"
fi

echo "3/4 Wazuh agent: collect Santa's log, install the block response, trust agent/trusted-teamids"
grep -q 'santa-wazuh: begin' "$O/etc/ossec.conf" || cat agent/ossec.conf.snippet >>"$O/etc/ossec.conf"
install -o root -g wazuh -m 750 agent/santa-block.sh "$O/active-response/bin/santa-block.sh"
grep -E '^[A-Z0-9]{10}( |$)' agent/trusted-teamids | while read -r id name; do
  if "$SANTACTL" rule --allow --teamid --identifier "$id" --comment "santa-wazuh trusted: $name" >/dev/null 2>&1; then
    echo "   trusted Team ID $id ($name)"
  else
    echo "   could not add Team ID $id ($name)"
  fi
done
"$O/bin/wazuh-control" restart >/dev/null

echo "4/4 Verify"
wait_for "JSON events in $LOG" "tail -1 $LOG | grep -q '^{'"
wait_for "the Wazuh log collector" "pgrep -f wazuh-logcollector"
echo "Done. Santa: $(status | awk -F'|' '/Mode/{gsub(/ /,"",$2); print $2; exit}') mode. Next: run 'python3 manager/santa5.py apply' against the Wazuh indexer."
