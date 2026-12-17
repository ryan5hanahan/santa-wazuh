#!/bin/sh
# Mac side of the integration. Run: sudo ./install-agent.sh   (idempotent)
set -eu
cd "$(dirname "$0")"
O=/Library/Ossec

grep -q 'santa-wazuh: begin' "$O/etc/ossec.conf" || cat agent/ossec.conf.snippet >>"$O/etc/ossec.conf"
install -o root -g wazuh -m 750 agent/santa-block.sh "$O/active-response/bin/santa-block.sh"
"$O/bin/wazuh-control" restart

echo "Done. Still manual: open agent/santa.mobileconfig and install it in System Settings > Device Management."
