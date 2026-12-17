"""Santa content for Wazuh 5: decoders, key-value lists and detection rules, as data.
santa5.py loads it through the indexer's Content Manager API. Edit here, then run `santa5.py apply`."""

J = "$_tmp_json."
X, T = J + "execution.", J + "execution.target."
# technique: (name, tactic id, tactic name). The dashboard's MITRE ATT&CK panels read the tactic.
MITRE = {"T1204.002": ("Malicious File", "TA0002", "Execution"), "T1553.002": ("Code Signing", "TA0005", "Defense Evasion"),
         "T1553.001": ("Gatekeeper Bypass", "TA0005", "Defense Evasion"), "T1091": ("Replication Through Removable Media", "TA0001", "Initial Access"),
         "T1005": ("Data from Local System", "TA0009", "Collection"), "T1543.001": ("Launch Agent", "TA0003", "Persistence"),
         "T1548.006": ("TCC Manipulation", "TA0004", "Privilege Escalation"), "T1055": ("Process Injection", "TA0005", "Defense Evasion"),
         "T1021.004": ("SSH", "TA0008", "Lateral Movement"), "T1110": ("Brute Force", "TA0006", "Credential Access"),
         "T1021.005": ("VNC", "TA0008", "Lateral Movement"), "T1562.001": ("Disable or Modify Tools", "TA0005", "Defense Evasion")}

# Lists. Values are free text (why the entry is there); only the key is matched.
#   santa_bad_sha256    yours: `santa5.py list add santa_bad_sha256 <sha256>`
#   santa_bad_teamids   yours: `santa5.py list add santa_bad_teamids <TeamID>`
#   santa_vt_malicious  maintained by `santa5.py vt`
KVDBS = ["santa_bad_sha256", "santa_bad_teamids", "santa_vt_malicious"]


def block(check, *maps):
    return {"check": check, "map": [dict([m]) for m in maps]}


def tag(check, name):
    return block(check, ("tags", f"array_append_unique({name})"))


def action(field, name, *maps):  # an event type Santa reports as one top-level key
    return block(f"exists({J}{field})", ("event.action", name), ("event.dataset", "santa." + field.split('.')[0]), *maps)


UNKNOWN = "string_eq($event.code, 'DECISION_ALLOW') AND string_eq($event.reason, 'REASON_UNKNOWN')"
DECODERS = [
    # One root per Wazuh space: it only lets Santa's log and the santa-status command through.
    {"name": "decoder/santa-root/0", "title": "Santa root",
     "check": "(starts_with($event.original, '{') AND contains($event.original, '\"event_time\":')) OR starts_with($event.original, \"wazuh: output: 'santa-status':\")",
     "normalize": [{"map": [{"_tmp_json": "parse_json($event.original)"}, {"observer.vendor": "North Pole Security"}, {"observer.product": "Santa"}]}]},

    {"name": "decoder/santa-event/0", "title": "Santa telemetry event", "parents": ["decoder/santa-root/0"],
     "check": f"exists({J}event_time)",
     "normalize": [
        {"map": [{"event.kind": "event"}, {"host.id": J + "machine_id"}]},
        # ---- execution ----
        action("execution.decision", "execution-allowed",
               ("event.category", "array_append(process)"), ("event.type", "array_append(start)"),
               ("event.code", X + "decision"), ("event.reason", X + "reason"),
               ("process.executable", T + "executable.path"), ("process.hash.sha256", T + "executable.hash.hash"), ("process.pid", T + "id.pid"),
               ("process.code_signature.team_id", T + "code_signature.team_id"), ("process.code_signature.signing_id", T + "code_signature.signing_id"),
               ("process.user.name", T + "effective_user.name"), ("user.name", T + "effective_user.name"),
               ("process.parent.executable", X + "instigator.executable.path"), ("process.parent.pid", T + "parent_id.pid"),
               ("process.working_directory", X + "working_directory.path"), ("url.original", X + "quarantine_url"),
               ("related.hash", "array_append($process.hash.sha256)"), ("event.outcome", "success")),
        block("string_eq($event.code, 'DECISION_DENY')", ("event.action", "execution-blocked"), ("event.outcome", "failure"), ("event.type", "array_append(denied)")),
        tag("string_eq($event.code, 'DECISION_DENY') AND regex_match($event.reason, '^REASON_(BINARY|CERT|TEAM_ID|SIGNING_ID|CDHASH)$')", "santa-blocklisted"),
        tag(UNKNOWN, "santa-unknown"),
        tag(UNKNOWN + " AND exists($url.original)", "santa-downloaded"),
        tag(UNKNOWN + " AND regex_match($process.executable, '^(/private/tmp/|/tmp/|/private/var/tmp/|/Users/Shared/|/Volumes/)|/Downloads/')", "santa-staging"),
        tag("in_kvdb($process.hash.sha256, santa_bad_sha256)", "santa-bad-hash"),
        tag("in_kvdb($process.hash.sha256, santa_vt_malicious)", "santa-vt-malicious"),
        tag("in_kvdb($process.code_signature.team_id, santa_bad_teamids)", "santa-bad-teamid"),
        # ---- removable media (Santa re-reports the internal "Apple Fabric" volumes at every start: not tagged) ----
        action("disk.action", "disk-seen", ("volume.mount_name", J + "disk.mount"), ("volume.bus_type", J + "disk.bus"),
               ("volume.product_name", J + "disk.model"), ("volume.device_name", J + "disk.volume")),
        block(f"string_eq({J}disk.action, 'ACTION_APPEARED') AND NOT string_eq({J}disk.bus, 'Apple Fabric')", ("event.action", "disk-mounted")),
        block(f"string_eq({J}disk.action, 'ACTION_BLOCKED')", ("event.action", "disk-blocked"), ("event.outcome", "failure")),
        # ---- file access authorization ----
        action("file_access.policy_decision", "file-access-audited", ("rule.name", J + "file_access.policy_name"), ("file.path", J + "file_access.target.path"),
               ("process.executable", J + "file_access.instigator.executable.path"), ("event.code", J + "file_access.policy_decision")),
        block("string_eq($event.dataset, 'santa.file_access') AND starts_with($event.code, 'POLICY_DECISION_DENIED')", ("event.action", "file-access-denied"), ("event.outcome", "failure")),
        # ---- macOS security events ----
        action("xprotect.detected.malware_identifier", "malware-detected", ("threat.software.name", J + "xprotect.detected.malware_identifier"), ("file.path", J + "xprotect.detected.detected_path")),
        action("xprotect.remediated.malware_identifier", "malware-remediated", ("threat.software.name", J + "xprotect.remediated.malware_identifier")),
        action("gatekeeper_override.target.path", "gatekeeper-overridden", ("file.path", J + "gatekeeper_override.target.path")),
        action("launch_item.action", "launch-item-changed", ("file.path", J + "launch_item.item_path"), ("event.code", J + "launch_item.action")),
        block("string_eq($event.dataset, 'santa.launch_item') AND string_eq($event.code, 'ACTION_ADD')", ("event.action", "launch-item-added")),
        action("tcc_modification.service", "tcc-changed", ("rule.name", J + "tcc_modification.service"), ("event.code", J + "tcc_modification.authorization_right"),
               ("process.code_signature.signing_id", J + "tcc_modification.identity")),
        tag("string_eq($event.dataset, 'santa.tcc_modification') AND string_eq($event.code, 'AUTHORIZATION_RIGHT_ALLOWED') AND "
            "regex_match($rule.name, 'SystemPolicyAllFiles|Accessibility|ScreenCapture|ListenEvent|PostEvent|EndpointSecurityClient')", "santa-tcc-sensitive"),
        action("codesigning_invalidated.instigator.executable.path", "code-signature-invalidated", ("process.executable", J + "codesigning_invalidated.instigator.executable.path")),
        # ---- remote access ----
        action("open_ssh.login.result", "ssh-login", ("event.category", "array_append(authentication)"), ("event.code", J + "open_ssh.login.result"),
               ("user.name", J + "open_ssh.login.user.name"), ("source.address", J + "open_ssh.login.source.address"), ("event.outcome", "failure")),
        block("string_eq($event.dataset, 'santa.open_ssh') AND string_eq($event.code, 'RESULT_AUTH_SUCCESS')", ("event.outcome", "success")),
        action("screen_sharing.attach.success", "screen-sharing-attached", ("source.address", J + "screen_sharing.attach.source.address")),
        {"map": [{"_tmp_json": "delete()"}]},
     ]},

    # `santactl status --json`, run hourly by the agent: is Santa up, and is it enforcing?
    {"name": "decoder/santa-status/0", "title": "Santa status", "parents": ["decoder/santa-root/0"],
     "check": "starts_with($event.original, \"wazuh: output: 'santa-status':\")",
     "parse|event.original": ["wazuh: output: 'santa-status':<_status>"],
     "normalize": [
        {"map": [{"event.kind": "state"}, {"event.dataset": "santa.status"},{"event.action": "santa-status"},
                 {"_st": "parse_json($_status)"}, {"event.code": "$_st.daemon.mode"}]},
        tag("NOT exists($_st.daemon.mode)", "santa-down"),
        tag("exists($_st.daemon.mode) AND NOT string_eq($_st.daemon.mode, 'Lockdown')", "santa-not-lockdown"),
     ]},
]


def rule(title, level, selection, *mitre, respond=False):
    r = {"metadata": {"title": title, "author": "santa-wazuh", "description": title, "references": ["https://northpole.dev"]},
         "enabled": True, "status": "stable", "level": level, "logsource": {"product": "santa"},
         "detection": {"condition": "selection", "selection": selection}}
    if mitre:
        tactics = dict.fromkeys(MITRE[m][1:] for m in mitre)
        r["mitre"] = {"tactic": {"id": [t[0] for t in tactics], "name": [t[1] for t in tactics]},
                      "technique": {"id": list(mitre), "name": [MITRE[m][0] for m in mitre]}}
    if respond:  # the santa-block active response monitor matches this tag
        r["tags"] = ["santa.block"]
    return r


def act(a): return {"event.action": a}
def tagged(t): return {"tags": [t]}


RULES = [
    # Known-bad: these four trigger the santa-block active response.
    rule("Santa: known-bad hash executed (your list)", "critical", tagged("santa-bad-hash"), "T1204.002", respond=True),
    rule("Santa: hash from the Wazuh threat intelligence feed executed", "critical",
         {"event.dataset": "santa.execution", "wazuh.threat.enrichments.matched.field": "process.hash.sha256"}, "T1204.002", respond=True),
    rule("Santa: binary signed by a blocklisted Team ID executed", "critical", tagged("santa-bad-teamid"), "T1204.002", "T1553.002", respond=True),
    rule("Santa: binary flagged malicious by VirusTotal executed", "critical", tagged("santa-vt-malicious"), "T1204.002", respond=True),
    # Execution
    rule("Santa: execution blocked", "medium", act("execution-blocked"), "T1204.002"),
    rule("Santa: blocklisted binary blocked", "high", tagged("santa-blocklisted"), "T1204.002"),
    rule("Santa: unknown binary allowed (Monitor mode)", "low", tagged("santa-unknown")),
    rule("Santa: unknown downloaded binary executed", "medium", tagged("santa-downloaded"), "T1204.002"),
    rule("Santa: unknown binary executed from a staging folder", "medium", tagged("santa-staging"), "T1204.002"),
    # macOS security events
    rule("Santa: disk mounted", "low", act("disk-mounted"), "T1091"),
    rule("Santa: removable media blocked", "medium", act("disk-blocked"), "T1091"),
    rule("Santa: watched file accessed (audit)", "low", act("file-access-audited"), "T1005"),
    rule("Santa: file access denied by policy", "high", act("file-access-denied"), "T1005"),
    rule("Santa: XProtect detected malware", "high", act("malware-detected"), "T1204.002"),
    rule("Santa: XProtect remediated malware", "medium", act("malware-remediated")),
    rule("Santa: Gatekeeper overridden by the user", "medium", act("gatekeeper-overridden"), "T1553.001"),
    rule("Santa: launch item added", "medium", act("launch-item-added"), "T1543.001"),
    rule("Santa: privacy permission (TCC) changed", "low", act("tcc-changed")),
    rule("Santa: sensitive privacy permission (TCC) granted", "medium", tagged("santa-tcc-sensitive"), "T1548.006"),
    rule("Santa: code signature invalidated at runtime", "medium", act("code-signature-invalidated"), "T1055"),
    # Remote access
    rule("Santa: SSH login succeeded", "low", {"event.action": "ssh-login", "event.outcome": "success"}, "T1021.004"),
    rule("Santa: SSH login failed", "medium", {"event.action": "ssh-login", "event.outcome": "failure"}, "T1110"),
    rule("Santa: Screen Sharing session attached", "medium", act("screen-sharing-attached"), "T1021.005"),
    # Health
    rule("Santa: daemon not running or santactl missing", "high", tagged("santa-down"), "T1562.001"),
    rule("Santa: not in Lockdown mode (not enforcing)", "low", tagged("santa-not-lockdown")),
]
# ponytail: no frequency rules (4.x 100613 "5 blocks in 2 min", 100692 "SSH brute force"). Wazuh 5 rules
# are per-event; add an Alerting bucket monitor over wazuh-findings-v5-security if you need them.
