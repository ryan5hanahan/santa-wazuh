#!/bin/sh
# Self-check against a throwaway Wazuh 5 stack (indexer + manager + agent) in Docker.
# Needs Docker (give Docker 8 GB of memory for it), git, jq, python3. Takes about 10 minutes.
#   ./test.sh          run everything, then remove the stack
#   KEEP=1 ./test.sh   leave the stack running (indexer on https://127.0.0.1:19200)
# Nothing is published except the indexer on 127.0.0.1:19200. State lives in .test5/ (git-ignored).
set -eu
cd "$(dirname "$0")"
V=${WAZUH_VERSION:-5.0.0}
W=${SANTA5_TEST_DIR:-$PWD/.test5}
SN=$W/wazuh-docker/single-node
DC="docker compose -p santa5 -f $SN/santa5.yml"
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

# --- stack ---
mkdir -p "$W"
[ -d "$W/wazuh-docker" ] || git clone -q --depth 1 -b "v$V" https://github.com/wazuh/wazuh-docker.git "$W/wazuh-docker" 2>/dev/null
if [ ! -d "$SN/config/credentials" ]; then   # Wazuh's own cert and credential tools, run inside a container
  curl -fsS -o "$SN/wazuh-certs-tool.sh" "https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-certs-tool-$V.sh"
  printf 'nodes:\n  indexer:\n    - name: wazuh.indexer\n      dns: "wazuh.indexer"\n  manager:\n    - name: wazuh.manager\n      ip: "127.0.0.1"\n      dns:\n        - "wazuh.manager"\n  dashboard:\n    - name: wazuh.dashboard\n      dns: "wazuh.dashboard"\n' >"$SN/config.yml"
  docker run --rm --user 0 --entrypoint bash -v "$W/wazuh-docker":/w -w /w/single-node "wazuh/wazuh-manager:$V" -c \
    'bash ../tools/utils/deployment/certificates-conf.sh --cert --copy --priv && bash ../tools/utils/deployment/credentials-conf.sh' >/dev/null 2>&1
fi
python3 - "$SN" <<'PY'
import re, sys
d = sys.argv[1]; s = open(d + '/docker-compose.yml').read()
s = re.sub(r'    ports:\n(      - .*\n)+', '', s)
s = s.replace('restart: always', 'restart: "no"').replace('container_name: single-node-', 'container_name: santa5-')
s = s.replace('-Xms${INDEXER_HEAP_SIZE:-2g} -Xmx${INDEXER_HEAP_SIZE:-2g}', '-Xms3g -Xmx3g')
s = s.replace('    hostname: wazuh.indexer\n', '    hostname: wazuh.indexer\n    ports:\n      - "127.0.0.1:19200:9200"\n')
s = s.replace('    hostname: wazuh.dashboard\n', '    hostname: wazuh.dashboard\n    ports:\n      - "127.0.0.1:15443:443"\n')   # only started by hand, for dashboard work
open(d + '/santa5.yml', 'w').write(s)
PY
docker rm -f santa5-agent >/dev/null 2>&1 || true
$DC down -v >/dev/null 2>&1 || true
$DC up -d wazuh.indexer wazuh.manager >/dev/null 2>&1
FAKE=
cleanup() { [ -z "$FAKE" ] || kill "$FAKE" 2>/dev/null || true; [ -n "${KEEP:-}" ] || { docker rm -f santa5-agent >/dev/null 2>&1; $DC down -v >/dev/null 2>&1; }; }
trap cleanup EXIT

export SANTA5_INDEXER=https://127.0.0.1:19200 SANTA5_INSECURE=1 SANTA5_USER=admin
SANTA5_PASSWORD=$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' "$SN/config/credentials/indexer.env" | cut -d= -f2-); export SANTA5_PASSWORD
ix() { curl -sk -u "admin:$SANTA5_PASSWORD" -H 'Content-Type: application/json' "$SANTA5_INDEXER$1" ${2:+-d "$2"}; }
i=0; until docker logs santa5-wazuh.manager 2>&1 | grep -q 'Event processing is now active'; do
  i=$((i + 1)); [ $i -le 60 ] || { echo "FAIL the Wazuh 5 stack did not come up"; exit 1; }; sleep 10; done

# --- install, twice (idempotent) ---
echo "     waiting for the indexer to download Wazuh's threat intelligence feed..."
i=0; until ix '/wazuh-threatintel-policies*/_search' '{"query":{"term":{"space.name":"standard"}}}' | jq -e '.hits.hits[0]._source.document.enrichments | index("hash_sha256")' >/dev/null 2>&1; do
  i=$((i + 1)); [ $i -le 90 ] || { echo "FAIL no threat intelligence feed after 15 minutes"; exit 1; }; sleep 10; done; sleep 20
python3 manager/santa5.py selftest
python3 manager/santa5.py apply >"$W/apply.out" && ok "apply" || { cat "$W/apply.out"; bad "apply"; }
i=0; while grep -q '^NOTE' "$W/apply.out"; do   # a new indexer takes a few minutes to offer its threat feed to custom content
  i=$((i + 1)); [ $i -le 30 ] || { bad "threat intelligence feed never became available"; break; }; sleep 20; python3 manager/santa5.py apply >"$W/apply.out"; done
python3 manager/santa5.py apply >/dev/null && ok "apply again (idempotent)" || bad "apply again"
BAD=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
VTBAD=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
FEED=$(ix '/wazuh-threatintel-enrichments*/_search?size=1' '{"query":{"term":{"document.type":"hash_sha256"}}}' | jq -r '.hits.hits[0]._source.document.name')
python3 manager/santa5.py list add santa_bad_sha256 $BAD test >/dev/null
python3 manager/santa5.py list add santa_bad_teamids BADTEAM123 test >/dev/null
python3 manager/santa5.py list show santa_bad_sha256 | grep -q "^$BAD" && ok "list add/show" || bad "list add/show"
python3 manager/santa5.py list add santa_bad_sha256 'x; rm -rf /' 2>/dev/null && bad "list rejects junk" || ok "list rejects junk"

# --- decoding and rules: each sample event must hit exactly these rules ---
L=/var/db/santa/santa.log
ev() { jq -cn --argjson e "$1" '{machine_id:"M1",event_time:"2026-12-16T00:00:00Z"} + $e'; }
exe() { ev "{\"execution\":{\"decision\":\"$1\",\"reason\":\"$2\",\"target\":{\"id\":{\"pid\":99999999},\"effective_user\":{\"name\":\"u\"},\"executable\":{\"path\":\"$3\",\"hash\":{\"hash\":\"${4:-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc}\"}}${5:-}}${6:-}}}"; }
check() { # description location event expected-rule-titles(joined with |)
  for try in 1 2 3; do   # content changes take a moment to reach the Engine
    got=$(python3 manager/santa5.py logtest "$2" "$3" | jq -r '.rules | join("|")')
    [ "$got" != "$4" ] && [ $try -lt 3 ] && sleep 20 || break
  done
  if [ "$got" = "$4" ]; then ok "$1"; else bad "$1: got '$got'"; fi
}
U="Santa: unknown binary allowed (Monitor mode)"
check "platform binary: no rule" $L "$(exe DECISION_ALLOW REASON_PLATFORM /bin/ls)" ""
check "unknown binary" $L "$(exe DECISION_ALLOW REASON_UNKNOWN /opt/x)" "$U"
check "unknown, downloaded" $L "$(exe DECISION_ALLOW REASON_UNKNOWN /opt/x '' '' ',"quarantine_url":"https://e.example/x"')" "$U|Santa: unknown downloaded binary executed"
check "unknown, staging folder" $L "$(exe DECISION_ALLOW REASON_UNKNOWN /Users/a/Downloads/x)" "$U|Santa: unknown binary executed from a staging folder"
check "your hash list" $L "$(exe DECISION_ALLOW REASON_BINARY /opt/x $BAD)" "Santa: known-bad hash executed (your list)"
check "threat intelligence feed" $L "$(exe DECISION_ALLOW REASON_BINARY /opt/x "$FEED")" "Santa: hash from the Wazuh threat intelligence feed executed"
check "bad Team ID list" $L "$(exe DECISION_ALLOW REASON_TEAM_ID /opt/x '' ',"code_signature":{"team_id":"BADTEAM123"}')" "Santa: binary signed by a blocklisted Team ID executed"
check "blocked, unknown" $L "$(exe DECISION_DENY REASON_UNKNOWN /opt/x)" "Santa: execution blocked"
check "blocked, blocklisted" $L "$(exe DECISION_DENY REASON_BINARY /opt/x)" "Santa: blocklisted binary blocked|Santa: execution blocked"
check "disk mounted" $L "$(ev '{"disk":{"action":"ACTION_APPEARED","bus":"USB","model":"Stick","volume":"V","mount":"/Volumes/V"}}')" "Santa: disk mounted"
check "internal disk ignored" $L "$(ev '{"disk":{"action":"ACTION_APPEARED","bus":"Apple Fabric","mount":"/"}}')" ""
check "disk blocked" $L "$(ev '{"disk":{"action":"ACTION_BLOCKED","bus":"USB"}}')" "Santa: removable media blocked"
check "file access audit" $L "$(ev '{"file_access":{"policy_name":"p","policy_decision":"POLICY_DECISION_ALLOWED_AUDIT_ONLY","target":{"path":"/t"},"instigator":{"executable":{"path":"/i"}}}}')" "Santa: watched file accessed (audit)"
check "file access denied" $L "$(ev '{"file_access":{"policy_name":"p","policy_decision":"POLICY_DECISION_DENIED","target":{"path":"/t"}}}')" "Santa: file access denied by policy"
check "xprotect detected" $L "$(ev '{"xprotect":{"detected":{"malware_identifier":"M","detected_path":"/p"}}}')" "Santa: XProtect detected malware"
check "xprotect remediated" $L "$(ev '{"xprotect":{"remediated":{"malware_identifier":"M"}}}')" "Santa: XProtect remediated malware"
check "gatekeeper override" $L "$(ev '{"gatekeeper_override":{"target":{"path":"/p"}}}')" "Santa: Gatekeeper overridden by the user"
check "launch item added" $L "$(ev '{"launch_item":{"action":"ACTION_ADD","item_type":"ITEM_TYPE_AGENT","item_path":"/p"}}')" "Santa: launch item added"
check "launch item removed: no rule" $L "$(ev '{"launch_item":{"action":"ACTION_REMOVE","item_path":"/p"}}')" ""
check "tcc changed" $L "$(ev '{"tcc_modification":{"service":"Camera","identity":"com.x","authorization_right":"AUTHORIZATION_RIGHT_ALLOWED"}}')" "Santa: privacy permission (TCC) changed"
check "tcc sensitive" $L "$(ev '{"tcc_modification":{"service":"SystemPolicyAllFiles","identity":"com.x","authorization_right":"AUTHORIZATION_RIGHT_ALLOWED"}}')" "Santa: privacy permission (TCC) changed|Santa: sensitive privacy permission (TCC) granted"
check "code signature invalidated" $L "$(ev '{"codesigning_invalidated":{"instigator":{"executable":{"path":"/p"}}}}')" "Santa: code signature invalidated at runtime"
check "ssh success" $L "$(ev '{"open_ssh":{"login":{"result":"RESULT_AUTH_SUCCESS","user":{"name":"u"},"source":{"address":"10.0.0.1"}}}}')" "Santa: SSH login succeeded"
check "ssh failure" $L "$(ev '{"open_ssh":{"login":{"result":"RESULT_AUTH_FAIL_PASSWD","source":{"address":"10.0.0.1"}}}}')" "Santa: SSH login failed"
check "screen sharing" $L "$(ev '{"screen_sharing":{"attach":{"success":true,"source":{"address":"10.0.0.1"}}}}')" "Santa: Screen Sharing session attached"
P="wazuh: output: 'santa-status':"
check "status: monitor mode" santa-status "$(printf '%s\n{\n  "daemon" : {\n    "mode" : "Monitor"\n  }\n}' "$P")" "Santa: not in Lockdown mode (not enforcing)"
check "status: lockdown" santa-status "$(printf '%s\n{"daemon":{"mode":"Lockdown"}}' "$P")" ""
check "status: santa down" santa-status "$(printf '%s\nAn error occurred communicating with the Santa daemon' "$P")" "Santa: daemon not running or santactl missing"
got=$(python3 manager/santa5.py logtest /var/log/syslog 'Dec 17 10:00:00 h sshd[1]: Failed password for root from 1.2.3.4' 2>/dev/null | jq -r '.decoders | length' 2>/dev/null || echo 0)
[ "${got:-0}" = 0 ] && ok "non-Santa events are left alone" || bad "non-Santa event was decoded ($got decoders)"

# --- live path: agent -> manager -> finding -> active response on the agent ---
MPW=$(grep '^WAZUH_MANAGER_API_PASSWORD=' "$SN/config/credentials/manager.env" | cut -d= -f2-)
JWT=$(printf 'user = "wazuh:%s"\n' "$MPW" | docker exec -i santa5-wazuh.manager curl -sk -K - -X POST "https://wazuh.manager:55000/security/user/authenticate?raw=true")
TOK=$(docker exec santa5-wazuh.manager curl -sk -X POST "https://wazuh.manager:55000/agents/enrollment-tokens" -H "Authorization: Bearer $JWT" \
  -H "Content-Type: application/json" -d '{"address":"wazuh.manager","embed_ca":true}' | sed -n 's/.*"token": *"\([^"]*\)".*/\1/p')
docker run -d --name santa5-agent --hostname mac-test --network santa5_default -e WAZUH_ENROLLMENT_TOKEN="$TOK" -e WAZUH_AGENT_NAME=mac-test "wazuh/wazuh-agent:$V" >/dev/null
sleep 30
docker cp agent/santa-block.sh santa5-agent:/var/ossec/active-response/bin/santa-block.sh >/dev/null
docker cp agent/ossec.conf.snippet santa5-agent:/tmp/snippet >/dev/null
# The agent image is Linux: a fake santactl records its calls and "trusts" Team ID TRUSTED001.
cat >"$W/santactl" <<'EOS'
#!/bin/sh
case "$*" in
  status*) echo '{"daemon":{"mode":"Monitor"}}'; exit 0 ;;
  *--check*TRUSTED001*) echo "Allowed (TeamID)"; exit 0 ;;
  *--check*) echo "No matching rule exists"; exit 0 ;;
esac
echo "$@" >>/tmp/santactl-calls
EOS
docker exec santa5-agent mkdir -p /usr/local/bin /var/db/santa /Library/Ossec/logs
docker cp "$W/santactl" santa5-agent:/usr/local/bin/santactl >/dev/null
docker exec santa5-agent sh -c '
  command -v jq >/dev/null 2>&1 || dnf install -y jq >/dev/null 2>&1; command -v jq >/dev/null || echo "FAIL could not install jq in the test agent"
  : >/var/db/santa/santa.log; chmod +x /usr/local/bin/santactl
  chown root:wazuh /var/ossec/active-response/bin/santa-block.sh; chmod 750 /var/ossec/active-response/bin/santa-block.sh
  cat /tmp/snippet >>/var/ossec/etc/ossec.conf; /var/ossec/bin/wazuh-control restart >/dev/null 2>&1'
sleep 15
live() { docker exec -i santa5-agent sh -c 'cat >>/var/db/santa/santa.log'; }
exe DECISION_ALLOW REASON_UNKNOWN /opt/unknown $VTBAD | live
exe DECISION_ALLOW REASON_BINARY /tmp/evil $BAD ',"code_signature":{"team_id":"UNTRUSTED1"}' | live
exe DECISION_ALLOW REASON_BINARY /tmp/evil2 $BAD ',"code_signature":{"team_id":"TRUSTED001"}' | live
exe DECISION_ALLOW REASON_TEAM_ID /tmp/evil3 '' ',"code_signature":{"team_id":"BADTEAM123"}' | live
echo "     waiting for the live events, findings and responses (up to 6 minutes)..."
i=0; until [ "$(docker exec santa5-agent sh -c 'sort -u /tmp/santactl-calls 2>/dev/null | grep -c .')" -ge 3 ] 2>/dev/null; do i=$((i + 1)); [ $i -le 36 ] || break; sleep 10; done
sleep 20
calls=$(docker exec santa5-agent sh -c 'sed -E "s/ --message.*//" /tmp/santactl-calls 2>/dev/null | sort -u' | paste -sd, -)
want="rule --block --identifier $BAD,rule --block --teamid --identifier BADTEAM123,rule --block --teamid --identifier UNTRUSTED1"
[ "$calls" = "$want" ] && ok "live: response blocked the hash, the untrusted signer and the listed Team ID; spared the trusted signer" || bad "live response: got '$calls'"
n=$(ix '/wazuh-events-v5-security/_search?size=0' '{"query":{"term":{"event.dataset":"santa.status"}}}' | jq '.hits.total.value')
[ "${n:-0}" -ge 1 ] && ok "live: santa-status command collected" || bad "live: no santa-status event"

# --- VirusTotal feeder against a fake API: the malicious hash lands in the list, answers are remembered ---
: >"$W/vt-requests"; rm -f "$W/vt-state.json"
python3 - "$W/vt-requests" <<'PY' &
import http.server, json, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        open(sys.argv[1], 'a').write(s.path + '\n')
        s.send_response(200); s.end_headers()
        s.wfile.write(json.dumps({'data': {'attributes': {'last_analysis_stats': {'malicious': 40 if s.path.endswith('b' * 64) else 0}}}}).encode())
    def log_message(s, *a): pass
http.server.HTTPServer(('127.0.0.1', 18099), H).serve_forever()
PY
FAKE=$!; sleep 1
vt() { SANTA_VT_API=http://127.0.0.1:18099/ VT_API_KEY=test SANTA5_STATE=$W/vt-state.json python3 manager/santa5.py vt; }
vt >/dev/null && ok "vt run" || bad "vt run"
python3 manager/santa5.py list show santa_vt_malicious | grep -q "^$VTBAD" && ok "vt: malicious hash added to the list" || bad "vt: malicious hash not in list"
before=$(grep -c . "$W/vt-requests" || true); vt >/dev/null
[ "$(grep -c . "$W/vt-requests" || true)" = "$before" ] && ok "vt: answers are remembered (no repeat lookups)" || bad "vt: repeated lookups"
check "vt verdict now hits" $L "$(exe DECISION_ALLOW REASON_UNKNOWN /opt/unknown $VTBAD)" "Santa: binary flagged malicious by VirusTotal executed|$U"

# --- sync server prototype: the Wazuh lists, served to Santa clients by Moroz ---
docker build -q -t santa-moroz sync >/dev/null 2>&1 || bad "sync: could not build the Moroz image"
mkdir -p "$W/sync/configs"; rm -f "$W/sync/configs/global.toml"
python3 manager/santa5.py sync-config "$W/sync/configs" >/dev/null && ok "sync: config generated from the lists" || bad "sync: config generation"
docker rm -f santa5-moroz >/dev/null 2>&1 || true
docker run -d --name santa5-moroz -p 127.0.0.1:18080:8080 -v "$W/sync/configs":/configs santa-moroz -use-tls=false -configs /configs -persist-events=false >/dev/null; sleep 2
santa_client() { # stage -> what a Santa client would receive (requests are zlib-compressed JSON)
  python3 -c 'import sys,zlib; sys.stdout.buffer.write(zlib.compress(b"{\"serial_num\":\"T\",\"hostname\":\"h\",\"client_mode\":\"MONITOR\"}"))' |
    curl -s -X POST -H 'Content-Type: application/json' -H 'Content-Encoding: deflate' --data-binary @- "http://127.0.0.1:18080/v1/santa/$1/TESTMACHINE"; }
served() { santa_client ruledownload | jq -r '[.rules[] | .policy + " " + .rule_type + " " + .identifier] | sort | join(",")'; }
[ "$(santa_client preflight | jq -r '.client_mode + " " + (.full_sync_interval|tostring)')" = "MONITOR 60" ] && ok "sync: preflight sets mode and interval" || bad "sync: preflight"
want="ALLOWLIST TEAMID KLZK8P68R5,BLOCKLIST BINARY $BAD,BLOCKLIST BINARY $VTBAD,BLOCKLIST TEAMID BADTEAM123"
got=$(served); [ "$got" = "$want" ] && ok "sync: serves trusted Team IDs, both hash lists and the bad Team ID list" || bad "sync rules: got '$got'"
python3 manager/santa5.py list remove santa_bad_sha256 $BAD >/dev/null && python3 manager/santa5.py sync-config "$W/sync/configs" >/dev/null
served | grep -q "$BAD" && bad "sync: removed entry is still served" || ok "sync: a list change reaches the server without a restart"
[ -n "${KEEP:-}" ] || docker rm -f santa5-moroz >/dev/null 2>&1

[ $fail = 0 ] && echo "ALL OK" || echo "FAILURES"
exit $fail
