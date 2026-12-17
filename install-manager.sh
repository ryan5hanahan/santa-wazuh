#!/bin/sh
# Manager side of the integration (Wazuh 4.x). Copy this repo to the manager and run:
#   sudo ./install-manager.sh
# Idempotent. Prompts once each for two optional keys (blank skips that feature), or pass
# them: sudo VT_API_KEY=... MB_AUTH_KEY=... ./install-manager.sh
set -eu
cd "$(dirname "$0")"
O=/var/ossec
CONF=$O/etc/ossec.conf
LIST=$O/etc/lists/santa-bad-sha256

[ -f "$CONF" ] || { echo "No $CONF: this needs a Wazuh 4.x manager (v5 is not supported)."; exit 1; }

cp -p "$CONF" "$CONF.pre-santa.$$"
install -o wazuh -g wazuh -m 660 manager/santa_rules.xml "$O/etc/rules/santa_rules.xml"

# Lists: santa-bad-sha256 and santa-bad-teamids are yours to edit; santa-malwarebazaar is machine-maintained.
# Each <list> must live in the existing <ruleset> block; a second block breaks list loading.
for l in santa-bad-sha256 santa-bad-teamids santa-malwarebazaar; do
  [ -f "$O/etc/lists/$l" ] || install -o wazuh -g wazuh -m 660 /dev/null "$O/etc/lists/$l"
  grep -q "etc/lists/$l</list>" "$CONF" ||
    sed -i "0,/<ruleset>/s|<ruleset>|&\\n    <list>etc/lists/$l</list>|" "$CONF"
done
grep -q '<name>santa-block</name>' "$CONF" || cat manager/ossec.conf.snippet >>"$CONF"
sed -i 's|<rules_id>100614[0-9,]*</rules_id>|<rules_id>100614,100618,100619,100711,100713</rules_id>|' "$CONF"  # older installs

# VirusTotal lookups of unknown binaries. Reuses Wazuh's own python wrapper script.
install -o root -g wazuh -m 750 manager/custom-santa-vt.py "$O/integrations/custom-santa-vt.py"
install -o root -g wazuh -m 750 "$O/integrations/virustotal" "$O/integrations/custom-santa-vt"
if ! grep -q '<name>custom-santa-vt</name>' "$CONF"; then
  if [ -z "${VT_API_KEY:-}" ] && [ -t 0 ]; then
    printf 'VirusTotal API key (blank to skip VirusTotal lookups): '
    stty -echo; read -r VT_API_KEY; stty echo; echo
  fi
  if printf '%s' "${VT_API_KEY:-}" | grep -Eqx '[0-9a-f]{64}'; then
    cat >>"$CONF" <<EOF
<ossec_config>
  <integration>
    <name>custom-santa-vt</name>
    <api_key>$VT_API_KEY</api_key>
    <rule_id>100615,100616,100617</rule_id>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
EOF
  else
    echo "No valid VirusTotal API key given (64 hex chars): VirusTotal lookups NOT enabled."
  fi
fi

# MalwareBazaar hash feed (optional): daily cron job that refreshes etc/lists/santa-malwarebazaar.
install -o root -g wazuh -m 750 manager/santa-malwarebazaar.py "$O/integrations/santa-malwarebazaar.py"
MB_KEYFILE=$O/etc/santa-malwarebazaar.key
if [ ! -s "$MB_KEYFILE" ]; then
  if [ -z "${MB_AUTH_KEY:-}" ] && [ -t 0 ]; then
    printf 'abuse.ch Auth-Key for the MalwareBazaar feed (blank to skip): '
    stty -echo; read -r MB_AUTH_KEY; stty echo; echo
  fi
  if printf '%s' "${MB_AUTH_KEY:-}" | grep -Eqx '[A-Za-z0-9]{16,}'; then
    (umask 077; printf '%s\n' "$MB_AUTH_KEY" >"$MB_KEYFILE")
    echo "17 4 * * * root $O/framework/python/bin/python3 $O/integrations/santa-malwarebazaar.py" \
      >/etc/cron.d/santa-malwarebazaar
    MB_FIRST_RUN=1
  else
    echo "No abuse.ch Auth-Key given: MalwareBazaar feed NOT enabled."
  fi
fi

if ! "$O/bin/wazuh-analysisd" -t; then
  cp -p "$CONF.pre-santa.$$" "$CONF"; rm -f "$O/etc/rules/santa_rules.xml"
  echo "Config test failed; ossec.conf restored and rules removed. Nothing restarted."
  exit 1
fi
"$O/bin/wazuh-control" restart
if [ -n "${MB_FIRST_RUN:-}" ]; then
  "$O/framework/python/bin/python3" "$O/integrations/santa-malwarebazaar.py" &&
    echo "MalwareBazaar feed fetched; see $O/logs/integrations.log" ||
    echo "MalwareBazaar first fetch FAILED; see $O/logs/integrations.log (cron will retry daily)."
fi
echo "Done. ossec.conf backup: $CONF.pre-santa.$$"
echo "Known-bad lists (one '<value>:' per line; restart the manager after editing):"
echo "  $LIST"
echo "  $O/etc/lists/santa-bad-teamids"
