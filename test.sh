#!/bin/sh
# Self-check. Needs docker + jq. Usage: ./test.sh
#  1. Loads the rules into a throwaway Wazuh manager and asserts which rule each event hits.
#  2. Runs santa-block.sh against a fake santactl.
set -eu
cd "$(dirname "$0")"
IMG=${IMG:-wazuh/wazuh-manager:4.14.11}
C=santa-wazuh-test
BAD=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
fail=0

ev() { jq -cn --argjson e "$1" '{machine_id:"M1",event_time:"2026-12-16T00:00:00Z"} + $e'; }
exe() { ev "{\"execution\":{\"decision\":\"$1\",\"reason\":\"$2\",\"mode\":\"MODE_MONITOR\",\"target\":{\"id\":{\"pid\":99999999},\"executable\":{\"path\":\"$3\",\"hash\":{\"type\":\"HASH_ALGO_SHA256\",\"hash\":\"${4:-bbbb}\"}}}${5:-}}}"; }

docker rm -f $C >/dev/null 2>&1 || true
docker run -d --name $C $IMG >/dev/null
trap 'docker rm -f $C >/dev/null' EXIT
i=0; until docker exec $C /var/ossec/bin/wazuh-control status 2>/dev/null | grep -q 'analysisd is running'; do
  i=$((i+1)); [ $i -lt 60 ] || { echo "manager did not start"; exit 1; }; sleep 2; done
docker exec $C mkdir /tmp/sw; docker cp install-manager.sh $C:/tmp/sw/; docker cp manager $C:/tmp/sw/
docker exec $C /tmp/sw/install-manager.sh >/dev/null 2>&1   # run twice: must be idempotent
docker exec $C sh -c "echo '$BAD:' >>/var/ossec/etc/lists/santa-bad-sha256 && echo 'BADTEAM123:' >>/var/ossec/etc/lists/santa-bad-teamids && /tmp/sw/install-manager.sh" >/dev/null 2>&1
[ "$(docker exec $C grep -c santa-bad-sha256 /var/ossec/etc/ossec.conf)" = 1 ] &&
  [ "$(docker exec $C grep -c '<name>santa-block</name>' /var/ossec/etc/ossec.conf)" = 1 ] &&
  echo "ok   install-manager idempotent" || { echo "FAIL install-manager not idempotent"; fail=1; }

check() { # expected-rule-id  location  event
  got=$(printf '%s\n' "$3" | docker exec -i $C /var/ossec/bin/wazuh-logtest -l "$2" 2>&1 |
        awk '/Phase 3/{p=1} p && /id: /{gsub(/[^0-9]/,"",$2); print $2; exit}')
  if [ "$got" = "$1" ]; then echo "ok   $1"; else echo "FAIL want $1 got '${got}': $3"; fail=1; fi
}
L=/var/db/santa/santa.log
check 100610 $L "$(exe DECISION_ALLOW REASON_TEAM_ID /bin/ls)"
check 100614 $L "$(exe DECISION_ALLOW REASON_UNKNOWN /tmp/evil $BAD)"
check 100611 $L "$(exe DECISION_DENY REASON_UNKNOWN /Applications/x)"
check 100612 $L "$(exe DECISION_DENY REASON_BINARY /Applications/x)"
check 100615 $L "$(exe DECISION_ALLOW REASON_UNKNOWN /opt/homebrew/bin/x)"
check 100616 $L "$(exe DECISION_ALLOW REASON_UNKNOWN /opt/x bbbb ',"quarantine_url":"https://evil.example/x.dmg"')"
check 100617 $L "$(exe DECISION_ALLOW REASON_UNKNOWN /Users/a/Downloads/x)"
check 100620 $L "$(ev '{"disk":{"action":"ACTION_APPEARED","volume":"USB","bus":"USB","model":"Stick","mount":"/Volumes/USB"}}')"
check 100622 $L "$(ev '{"disk":{"action":"ACTION_APPEARED","bus":"Apple Fabric","mount":"/System/Volumes/Data"}}')"
check 100621 $L "$(ev '{"disk":{"action":"ACTION_BLOCKED","volume":"USB"}}')"
check 100630 $L "$(ev '{"file_access":{"policy_name":"Cookies","policy_decision":"POLICY_DECISION_ALLOWED_AUDIT_ONLY","instigator":{"executable":{"path":"/bin/cat"}},"target":{"path":"/x"}}}')"
check 100631 $L "$(ev '{"file_access":{"policy_name":"Cookies","policy_decision":"POLICY_DECISION_DENIED","instigator":{"executable":{"path":"/bin/cat"}},"target":{"path":"/x"}}}')"
check 100640 $L "$(ev '{"xprotect":{"detected":{"malware_identifier":"mal_id","detected_path":"/detected/path"}}}')"
check 100641 $L "$(ev '{"xprotect":{"remediated":{"malware_identifier":"mal_id"}}}')"
check 100650 $L "$(ev '{"gatekeeper_override":{"target":{"path":"/Applications/x.app"}}}')"
check 100660 $L "$(ev '{"launch_item":{"action":"ACTION_ADD","item_type":"ITEM_TYPE_DAEMON","item_path":"/Library/LaunchDaemons/x.plist"}}')"
check 100670 $L "$(ev '{"tcc_modification":{"service":"SystemPolicyDocumentsFolder","identity":"com.x","authorization_right":"AUTHORIZATION_RIGHT_ALLOWED"}}')"
check 100671 $L "$(ev '{"tcc_modification":{"service":"SystemPolicyAllFiles","identity":"com.x","authorization_right":"AUTHORIZATION_RIGHT_ALLOWED"}}')"
check 100680 $L "$(ev '{"codesigning_invalidated":{"instigator":{"executable":{"path":"/x"}}}}')"
check 100690 $L "$(ev '{"open_ssh":{"login":{"result":"RESULT_AUTH_SUCCESS","user":{"name":"u"},"source":{"address":"1.2.3.4"}}}}')"
check 100691 $L "$(ev '{"open_ssh":{"login":{"result":"RESULT_AUTH_FAIL_PASSWD","source":{"address":"1.2.3.4"}}}}')"
check 100695 $L "$(ev '{"screen_sharing":{"attach":{"success":true,"source":{"address":"1.2.3.4"}}}}')"
S=santa-status
check 100701 $S "ossec: output: 'santa-status': An error occurred communicating with the Santa daemon."
check 100702 $S "ossec: output: 'santa-status': { \"daemon\" : { \"mode\" : \"Monitor\" } }"
check 100700 $S "ossec: output: 'santa-status': { \"daemon\" : { \"mode\" : \"Lockdown\" } }"

check 100711 santa-vt '{"integration":"santa-vt","santa_vt":{"verdict":"malicious","malicious":40},"execution":{"target":{"executable":{"path":"/tmp/evil"}}}}'
check 100713 santa-vt '{"integration":"santa-vt","santa_vt":{"verdict":"malicious","malicious":40},"execution":{"target":{"executable":{"path":"/tmp/evil"},"code_signature":{"team_id":"SOMEDEV123"}}}}'
check 100619 $L "$(ev '{"execution":{"decision":"DECISION_ALLOW","reason":"REASON_UNKNOWN","target":{"executable":{"path":"/Applications/x","hash":{"hash":"cccc"}},"code_signature":{"team_id":"BADTEAM123"}}}}')"
check 100712 santa-vt '{"integration":"santa-vt","santa_vt":{"verdict":"suspicious","malicious":1,"suspicious":0},"execution":{"target":{"executable":{"path":"/tmp/x"}}}}'

# --- VirusTotal integration against a fake VirusTotal: malicious hash -> alert 100711, once ---
docker exec -i $C sh -c 'cat >/tmp/fakevt.py' <<'EOF'
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        if "recent.csv" in s.path:  # fake MalwareBazaar export: one macOS sample, one Windows
            s.send_response(200); s.end_headers()
            s.wfile.write(('# MalwareBazaar\n"2026-01-01 00:00:00","%s","m","s","r","x","macho","application/x-mach-binary","AMOS"\n'
                           '"2026-01-01 00:00:00","%s","m","s","r","x.exe","exe","application/x-dosexec","Stealc"\n' % ("f" * 64, "9" * 64)).encode())
            return
        bad = s.path.endswith("a" * 64)
        s.send_response(200 if bad else 404); s.end_headers()
        if bad: s.wfile.write(json.dumps({"data": {"attributes": {"last_analysis_stats": {"malicious": 40, "suspicious": 1}}}}).encode())
http.server.HTTPServer(("127.0.0.1", 8099), H).serve_forever()
EOF
docker exec -d $C /var/ossec/framework/python/bin/python3 /tmp/fakevt.py
vt() { docker exec -i $C sh -c 'cat >/tmp/alert.json; chmod 644 /tmp/alert.json' <<EOF
{"agent":{"id":"000","name":"t"},"rule":{"id":"${2:-100615}"},"data":{"execution":{"target":{"id":{"pid":1},"executable":{"path":"/tmp/evil","hash":{"hash":"$1"}}}}}}
EOF
  docker exec -u wazuh -e SANTA_VT_API=http://127.0.0.1:8099/ $C /var/ossec/integrations/custom-santa-vt /tmp/alert.json fakekey; }
docker exec $C /var/ossec/integrations/custom-santa-vt --selftest >/dev/null && echo "ok   santa-vt selftest" || { echo "FAIL santa-vt selftest"; fail=1; }
sleep 1; vt $BAD; vt $BAD; vt bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; sleep 4
n=$(docker exec $C grep -c '"id":"100711"' /var/ossec/logs/alerts/alerts.json || true)
[ "$n" = 1 ] && echo "ok   santa-vt malicious hash alerts once (cached)" || { echo "FAIL santa-vt: want 1 alert 100711, got $n"; docker exec $C tail -5 /var/ossec/logs/integrations.log; fail=1; }
docker exec $C grep -q 'bbbbbbbb.* unknown' /var/ossec/logs/integrations.log && echo "ok   santa-vt unknown hash no alert" || { echo "FAIL santa-vt unknown"; fail=1; }
# Budget: lookups 1-2 were made above. A 3rd ordinary one fits, a 4th is deferred, and a
# priority (downloaded/staged) one may still use the reserved slot.
vt cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc; vt dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd; vt eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee 100616
I=/var/ossec/logs/integrations.log
docker exec $C grep -q 'cccccccc.* unknown' $I && docker exec $C grep -q 'deferred dddddddd' $I && docker exec $C grep -q 'eeeeeeee.* unknown' $I &&
  echo "ok   santa-vt budget defers ordinary lookups, keeps reserve for priority" || { echo "FAIL santa-vt budget"; docker exec $C tail -6 $I; fail=1; }

# --- MalwareBazaar feed against a fake export: macOS hash lands in the list and rule 100618 fires ---
MB=/var/ossec/integrations/santa-malwarebazaar.py; PY=/var/ossec/framework/python/bin/python3
docker exec $C $PY $MB --selftest >/dev/null && echo "ok   malwarebazaar selftest" || { echo "FAIL malwarebazaar selftest"; fail=1; }
docker exec $C sh -c 'echo testkey1234567890 >/var/ossec/etc/santa-malwarebazaar.key'
docker exec -e 'SANTA_MB_URL=http://127.0.0.1:8099/{key}/recent.csv' $C $PY $MB || { echo "FAIL malwarebazaar run"; docker exec $C tail -3 $I; fail=1; }
F=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
[ "$(docker exec $C cat /var/ossec/etc/lists/santa-malwarebazaar)" = "$F:" ] && echo "ok   malwarebazaar keeps only the macOS hash" || { echo "FAIL malwarebazaar list"; docker exec $C cat /var/ossec/etc/lists/santa-malwarebazaar; fail=1; }
docker exec -e 'SANTA_MB_URL=http://127.0.0.1:8099/{key}/nope' $C $PY $MB 2>/dev/null || true   # a failing fetch...
docker exec -e 'SANTA_MB_URL=http://127.0.0.1:1/{key}/x' $C $PY $MB 2>/dev/null || true
if [ "$(docker exec $C grep -c 'santa-malwarebazaar: failed' $I)" = 2 ] && ! docker exec $C grep -q testkey1234567890 $I; then
  echo "ok   malwarebazaar failures are logged without the key"; else echo "FAIL malwarebazaar leaks key or does not log failures"; docker exec $C tail -3 $I; fail=1; fi
check 100618 $L "$(exe DECISION_ALLOW REASON_TEAM_ID /Applications/x $F)"

# --- active response script, fake santactl (it "trusts" Team ID TRUSTED001) ---
T=$(mktemp -d)
printf '%s\n' '#!/bin/sh' \
  'case "$*" in *--check*TRUSTED001*) echo "Allowed (TeamID)"; exit 0 ;; *--check*) echo "No matching rule exists"; exit 0 ;; esac' \
  "echo \"\$@\" >>$T/calls" >"$T/santactl"
chmod +x "$T/santactl"
ar() { # rule-id hash team-id  -> prints the santactl rule changes it made, comma separated
  : >"$T/calls"
  jq -cn --arg r "$1" --arg h "$2" --arg t "$3" '{command:"add",parameters:{alert:{rule:{id:$r},data:{execution:{target:{id:{pid:99999999},executable:{path:"/tmp/evil",hash:{hash:$h}},code_signature:{team_id:$t}}}}}}}' |
    SANTACTL="$T/santactl" LOG="$T/log" sh agent/santa-block.sh >/dev/null 2>&1 || true
  sed -E 's/ --message.*//' "$T/calls" | paste -sd, -
}
archeck() { # description expected-calls rule hash team
  got=$(ar "$3" "$4" "$5"); if [ "$got" = "$2" ]; then echo "ok   santa-block $1"; else echo "FAIL santa-block $1: got '$got'"; fail=1; fi; }
H="rule --block --identifier $BAD"
archeck "list hit, unknown signer: blocks hash and Team ID" "$H,rule --block --teamid --identifier UNTRUSTED1" 100614 $BAD UNTRUSTED1
archeck "list hit, trusted signer: blocks hash only"        "$H" 100618 $BAD TRUSTED001
archeck "VirusTotal verdict: never escalates to Team ID"    "$H" 100713 $BAD UNTRUSTED1
archeck "unsigned or Apple platform: hash only"             "$H" 100614 $BAD platform
archeck "bad Team ID list: blocks the Team ID"              "rule --block --teamid --identifier BADTEAM123" 100619 $BAD BADTEAM123
archeck "rejects a malformed hash"                          "" 100614 'aa; rm -rf /' ''
archeck "rejects a malformed Team ID"                       "" 100619 '' 'x; rm -rf /'
rm -rf "$T"
exit $fail
