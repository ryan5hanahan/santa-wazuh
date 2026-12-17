#!/bin/sh
# Wazuh 5 active response: block in Santa what the triggering finding identified, and kill the
# offending process if it is still running. Runs for the four "known-bad" Santa rules:
#   - your hash list, the Wazuh threat intelligence feed, VirusTotal: block the SHA-256
#   - your hash list and the feed also block the signer's Team ID, unless Santa has an allow rule
#     for it (VirusTotal verdicts never escalate: a few engines flagging a legitimate tool would
#     otherwise block everything that developer ships)
#   - your bad Team ID list: block the Team ID
# Install: /Library/Ossec/active-response/bin/santa-block.sh (root:wazuh 750)
# ponytail: stateless (blocks are permanent). Undo with:
#   sudo santactl rule --remove --identifier <sha256>
#   sudo santactl rule --remove --teamid --identifier <TeamID>
SANTACTL=${SANTACTL:-/usr/local/bin/santactl}
LOG=${LOG:-/Library/Ossec/logs/active-responses.log}
JQ=${JQ:-/usr/bin/jq}

read -r INPUT   # one line; execd keeps stdin open, so never read to EOF
get() { printf '%s' "$INPUT" | "$JQ" -r "$1 // empty"; }
log() { echo "$(date '+%Y/%m/%d %H:%M:%S') santa-block: $*" >>"$LOG"; }
block() { # block <hash|teamid> <identifier>
  [ "$1" = teamid ] && flag=--teamid || flag=
  # shellcheck disable=SC2086
  if out=$("$SANTACTL" rule --block $flag --identifier "$2" \
        --message "Blocked by Wazuh ($why)" --comment "wazuh: $why" 2>&1); then
    log "blocked $1 $2 ($path): $out"
  else
    log "FAILED to block $1 $2 ($path): $out"; return 1
  fi
}

[ -x "$JQ" ] || { log "jq not found at $JQ (needs macOS 15+): nothing done"; exit 1; }
[ "$(get .command)" = enable ] || exit 0

hash=$(get .process.hash.sha256)
team=$(get .process.code_signature.team_id)
path=$(get .process.executable)
pid=$(get .process.pid)
tags=" $(get '(.tags // []) | join(" ")') "
feed=$(get '[.wazuh.threat.enrichments[]? | select(.matched.field == "process.hash.sha256")] | length')
why=$(get .wazuh.rule.title | tr -cd 'A-Za-z0-9 :.()-' | cut -c1-80)

# Input comes over the network from the manager and we run as root: validate strictly.
# A real Team ID is 10 characters; this also excludes Apple's "platform".
printf '%s' "$hash" | grep -Eqx '[0-9a-f]{64}' || hash=
printf '%s' "$team" | grep -Eqx '[A-Z0-9]{10}' || team=
has() { case "$tags" in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

rc=0; done=
if has santa-bad-teamid && [ -n "$team" ]; then block teamid "$team" || rc=1; done=1; fi
if [ -n "$hash" ] && { has santa-bad-hash || has santa-vt-malicious || [ "${feed:-0}" -gt 0 ]; }; then
  block hash "$hash" || rc=1; done=1
  if [ -n "$team" ] && ! has santa-bad-teamid && { has santa-bad-hash || [ "${feed:-0}" -gt 0 ]; }; then
    case "$("$SANTACTL" rule --check --teamid --identifier "$team" 2>/dev/null)" in
      Allowed*) log "signer $team is trusted in Santa: not blocking the Team ID" ;;
      *) block teamid "$team" || rc=1 ;;
    esac
  fi
fi
if [ -z "$done" ]; then
  log "nothing valid to block in finding (${why:-?})"
  exit 1
fi

# Only kill if that pid is still the same executable (guards against pid reuse).
if printf '%s' "$pid" | grep -Eqx '[0-9]+' && [ "$pid" -gt 1 ] &&
   [ "$(ps -o comm= -p "$pid" 2>/dev/null)" = "$path" ]; then
  kill -9 "$pid" && log "killed pid $pid ($path)"
fi
exit $rc
