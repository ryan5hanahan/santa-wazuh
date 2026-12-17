#!/bin/sh
# Wazuh active response: add a Santa block rule for the SHA-256 in the triggering alert
# and kill the offending process if it is still running.
# Install: /Library/Ossec/active-response/bin/santa-block.sh (root:wazuh 750)
# ponytail: stateless (block is permanent). Undo with:
#   sudo santactl rule --remove --identifier <sha256>
SANTACTL=${SANTACTL:-/usr/local/bin/santactl}
LOG=${LOG:-/Library/Ossec/logs/active-responses.log}

read -r INPUT
get() { printf '%s' "$INPUT" | /usr/bin/jq -r "$1 // empty"; }
log() { echo "$(date '+%Y/%m/%d %H:%M:%S') santa-block: $*" >>"$LOG"; }

[ "$(get .command)" = add ] || exit 0

exe='.parameters.alert.data.execution.target'
hash=$(get "$exe.executable.hash.hash")
path=$(get "$exe.executable.path")
pid=$(get "$exe.id.pid")
rule=$(get .parameters.alert.rule.id)

# Non-Santa alerts (e.g. VirusTotal 87105): hash the flagged file ourselves.
if [ -z "$hash" ]; then
  path=$(get '.parameters.alert.data.virustotal.source.file // .parameters.alert.syscheck.path')
  [ -f "$path" ] && hash=$(/usr/bin/shasum -a 256 "$path" | cut -d' ' -f1)
fi

# Input comes over the network from the manager and we run as root: validate strictly.
if ! printf '%s' "$hash" | grep -Eqx '[0-9a-f]{64}'; then
  log "no valid sha256 in alert (rule ${rule:-?}), nothing done"
  exit 1
fi

if out=$("$SANTACTL" rule --block --identifier "$hash" \
      --message "Blocked by Wazuh (rule $rule)" --comment "wazuh rule $rule" 2>&1); then
  log "blocked $hash ($path): $out"
else
  log "FAILED to block $hash ($path): $out"
  exit 1
fi

# Only kill if that pid is still the same executable (guards against pid reuse).
if printf '%s' "$pid" | grep -Eqx '[0-9]+' && [ "$pid" -gt 1 ] &&
   [ "$(ps -o comm= -p "$pid" 2>/dev/null)" = "$path" ]; then
  kill -9 "$pid" && log "killed pid $pid ($path)"
fi
exit 0
