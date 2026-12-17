#!/bin/sh
# Wazuh active response: block what the triggering alert identified in Santa, and kill the
# offending process if it is still running.
#   - hash hits (your list 100614, MalwareBazaar 100618, VirusTotal 100711/100713): block the SHA-256
#   - 100614/100618 also block the signer's Team ID, unless Santa has an allow rule for it
#     (VirusTotal verdicts never escalate: a few engines flagging a legitimate tool would
#     otherwise block everything that developer ships)
#   - bad Team ID list (100619): block the Team ID
# Install: /Library/Ossec/active-response/bin/santa-block.sh (root:wazuh 750)
# ponytail: stateless (blocks are permanent). Undo with:
#   sudo santactl rule --remove --identifier <sha256>
#   sudo santactl rule --remove --teamid --identifier <TeamID>
SANTACTL=${SANTACTL:-/usr/local/bin/santactl}
LOG=${LOG:-/Library/Ossec/logs/active-responses.log}

read -r INPUT
get() { printf '%s' "$INPUT" | /usr/bin/jq -r "$1 // empty"; }
log() { echo "$(date '+%Y/%m/%d %H:%M:%S') santa-block: $*" >>"$LOG"; }
block() { # block <hash|teamid> <identifier>
  [ "$1" = teamid ] && flag=--teamid || flag=
  # shellcheck disable=SC2086
  if out=$("$SANTACTL" rule --block $flag --identifier "$2" \
        --message "Blocked by Wazuh (rule $rule)" --comment "wazuh rule $rule" 2>&1); then
    log "blocked $1 $2 ($path): $out"
  else
    log "FAILED to block $1 $2 ($path): $out"; return 1
  fi
}

[ "$(get .command)" = add ] || exit 0

exe='.parameters.alert.data.execution.target'
hash=$(get "$exe.executable.hash.hash")
team=$(get "$exe.code_signature.team_id")
path=$(get "$exe.executable.path")
pid=$(get "$exe.id.pid")
rule=$(get .parameters.alert.rule.id)

# Non-Santa alerts (e.g. Wazuh's VirusTotal 87105): hash the flagged file ourselves.
if [ -z "$hash" ]; then
  path=$(get '.parameters.alert.data.virustotal.source.file // .parameters.alert.syscheck.path')
  [ -f "$path" ] && hash=$(/usr/bin/shasum -a 256 "$path" | cut -d' ' -f1)
fi

# Input comes over the network from the manager and we run as root: validate strictly.
# A real Team ID is 10 characters; this also excludes Apple's "platform".
printf '%s' "$hash" | grep -Eqx '[0-9a-f]{64}' || hash=
printf '%s' "$team" | grep -Eqx '[A-Z0-9]{10}' || team=

rc=0; done=
case "$rule" in
  100619) [ -n "$team" ] && { block teamid "$team" || rc=1; done=1; } ;;
  *)
    [ -n "$hash" ] && { block hash "$hash" || rc=1; done=1; }
    case "$rule" in 100614 | 100618)
      if [ -n "$team" ]; then
        case "$("$SANTACTL" rule --check --teamid --identifier "$team" 2>/dev/null)" in
          Allowed*) log "signer $team is trusted in Santa: not blocking the Team ID" ;;
          *) block teamid "$team" || rc=1 ;;
        esac
      fi ;;
    esac ;;
esac
if [ -z "$done" ]; then
  log "nothing valid to block in alert (rule ${rule:-?})"
  exit 1
fi

# Only kill if that pid is still the same executable (guards against pid reuse).
if printf '%s' "$pid" | grep -Eqx '[0-9]+' && [ "$pid" -gt 1 ] &&
   [ "$(ps -o comm= -p "$pid" 2>/dev/null)" = "$path" ]; then
  kill -9 "$pid" && log "killed pid $pid ($path)"
fi
exit $rc
