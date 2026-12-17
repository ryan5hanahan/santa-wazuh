#!/bin/sh
# Manager side of the integration (Wazuh 4.x). Copy this repo to the manager and run:
#   sudo ./install-manager.sh        (idempotent; prompts once for a VirusTotal API key,
#                                     or pass it: sudo VT_API_KEY=... ./install-manager.sh)
set -eu
cd "$(dirname "$0")"
O=/var/ossec
CONF=$O/etc/ossec.conf
LIST=$O/etc/lists/santa-bad-sha256

[ -f "$CONF" ] || { echo "No $CONF: this needs a Wazuh 4.x manager (v5 is not supported)."; exit 1; }

cp -p "$CONF" "$CONF.pre-santa.$$"
install -o wazuh -g wazuh -m 660 manager/santa_rules.xml "$O/etc/rules/santa_rules.xml"
[ -f "$LIST" ] || install -o wazuh -g wazuh -m 660 /dev/null "$LIST"

# The <list> must live in the existing <ruleset> block; a second block breaks list loading.
grep -q 'etc/lists/santa-bad-sha256' "$CONF" ||
  sed -i '0,/<ruleset>/s|<ruleset>|&\n    <list>etc/lists/santa-bad-sha256</list>|' "$CONF"
grep -q '<name>santa-block</name>' "$CONF" || cat manager/ossec.conf.snippet >>"$CONF"
sed -i 's|<rules_id>100614</rules_id>|<rules_id>100614,100711</rules_id>|' "$CONF"  # pre-VirusTotal installs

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

if ! "$O/bin/wazuh-analysisd" -t; then
  cp -p "$CONF.pre-santa.$$" "$CONF"; rm -f "$O/etc/rules/santa_rules.xml"
  echo "Config test failed; ossec.conf restored and rules removed. Nothing restarted."
  exit 1
fi
"$O/bin/wazuh-control" restart
echo "Done. ossec.conf backup: $CONF.pre-santa.$$"
echo "Add known-bad hashes to $LIST as '<sha256>:' lines, then restart the manager."
