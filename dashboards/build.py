"""Generates santa-overview.ndjson and santa-telemetry.ndjson (Wazuh 5) next to this file. Run: python3 dashboards/build.py"""
import json, sys
IP = 'wazuh-findings-v5-security*'     # findings: one document per rule match
objs = []
ARCH = 'wazuh-events-v5-security*'     # events: one document per Santa event
def ref(ip): return [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": ip}]
REF = ref(IP)
def ss(q): return json.dumps({"query": {"query": q, "language": "kuery"}, "filter": [], "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})
def vis(id, title, typ, aggs, params, query, ip=IP):
    objs.append({"id": id, "type": "visualization", "attributes": {"title": title, "uiStateJSON": "{}", "description": "", "version": 1,
        "visState": json.dumps({"title": title, "type": typ, "aggs": aggs, "params": params}),
        "kibanaSavedObjectMeta": {"searchSourceJSON": ss(query)}}, "references": ref(ip)})
def md(id, text):
    objs.append({"id": id, "type": "visualization", "attributes": {"title": id, "uiStateJSON": "{}", "description": "", "version": 1,
        "visState": json.dumps({"title": id, "type": "markdown", "aggs": [], "params": {"fontSize": 12, "openLinksInNewTab": False, "markdown": text}}),
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}, "references": []})
def controls(id, ip, fields):
    """Dropdown filters that apply to the whole dashboard."""
    cs = [{"id": str(i), "indexPatternRefName": f"control_{i}_index_pattern", "fieldName": f, "parent": "", "label": label, "type": "list",
           "options": {"type": "terms", "multiselect": True, "dynamicOptions": True, "size": 20, "order": "desc"}} for i, (label, f) in enumerate(fields)]
    objs.append({"id": id, "type": "visualization", "attributes": {"title": "Filter this dashboard", "uiStateJSON": "{}", "description": "", "version": 1,
        "visState": json.dumps({"title": "Filter this dashboard", "type": "input_control_vis", "aggs": [],
                                "params": {"controls": cs, "updateFiltersOnChange": True, "useTimeFilter": True, "pinFilters": False}}),
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
        "references": [{"name": f"control_{i}_index_pattern", "type": "index-pattern", "id": ip} for i in range(len(fields))]})
def ratio(id, title, panel, label, numerator, denominator, pattern):
    """TSVB panel showing numerator/denominator as a percentage. panel: 'metric' (one figure for the range) or 'timeseries'."""
    q = lambda x: {"query": x, "language": "kuery"}
    p = {"id": id, "type": panel, "time_field": "@timestamp", "index_pattern": pattern, "default_index_pattern": pattern, "default_timefield": "@timestamp",
         "interval": "", "axis_position": "left", "axis_formatter": "percent", "axis_scale": "normal", "show_legend": 0, "show_grid": 1, "isModelInvalid": False,
         "time_range_mode": "entire_time_range", "background_color_rules": [{"id": "r1"}],
         "series": [{"id": "s1", "label": label, "color": "#E7664C", "split_mode": "everything", "formatter": "percent", "chart_type": "line", "line_width": 2,
                     "point_size": 0, "fill": 0.2, "stacked": "none", "separate_axis": 0, "axis_position": "right",
                     "metrics": [{"id": "m1", "type": "filter_ratio", "numerator": q(numerator), "denominator": q(denominator)}]}]}
    objs.append({"id": id, "type": "visualization", "attributes": {"title": title, "uiStateJSON": "{}", "description": "", "version": 1,
        "visState": json.dumps({"title": title, "type": "metrics", "aggs": [], "params": p}),
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}, "references": []})
def dash(id, title, desc, layout):
    layout = [(p, t, x, y, w, 9) if y == 0 else (p, t, x, y + 4, w, h) for p, t, x, y, w, h in layout]   # top row (intro, filters) needs 9 rows in OSD 3
    panels = [{"version": "3.6.0", "panelIndex": str(i), "embeddableConfig": ({"hidePanelTitles": True} if pid.startswith("santa-md-") else {}),
               "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i)}, "panelRefName": f"panel_{i}"} for i, (pid, _, x, y, w, h) in enumerate(layout)]
    objs.append({"id": id, "type": "dashboard", "attributes": {"title": title, "description": desc, "hits": 0, "version": 1,
        "panelsJSON": json.dumps(panels), "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}), "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now",
        "refreshInterval": {"pause": False, "value": 60000}, "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
        "references": [{"name": f"panel_{i}", "type": t, "id": pid} for i, (pid, t, *_) in enumerate(layout)]})
count = {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}
def cnt(label): return {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": label}}
def terms(id, field, label, size=10, schema="bucket", missing=None):
    return {"id": str(id), "enabled": True, "type": "terms", "schema": schema, "params": {"field": field, "orderBy": "1", "order": "desc", "size": size,
            "customLabel": label, "otherBucket": False, "missingBucket": missing is not None, "missingBucketLabel": missing or "-"}}
def filters(id, pairs, schema="group"):
    return {"id": str(id), "enabled": True, "type": "filters", "schema": schema, "params": {"filters": [{"input": {"query": q, "language": "kuery"}, "label": l} for l, q in pairs]}}
def ids(*a): return "rule.id:(" + " or ".join(str(x) for x in a) + ")"
TABLE = {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False, "sort": {"columnIndex": None, "direction": None}, "showTotal": False, "totalFunc": "sum", "percentageCol": ""}
METRIC = {"addTooltip": True, "addLegend": False, "type": "metric", "metric": {"percentageMode": False, "useRanges": False, "colorSchema": "Green to Red", "metricColorMode": "None",
          "colorsRange": [{"from": 0, "to": 10000000}], "labels": {"show": True}, "invertColors": False, "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": 36}}}
def HIST(ytitle): return {"type": "histogram", "grid": {"categoryLines": False},
    "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True, "style": {}, "scale": {"type": "linear"}, "labels": {"show": True, "filter": True, "truncate": 100}, "title": {}}],
    "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left", "show": True, "style": {}, "scale": {"type": "linear", "mode": "normal"}, "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100}, "title": {"text": ytitle}}],
    "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked", "data": {"label": "Count", "id": "1"}, "valueAxis": "ValueAxis-1", "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": True}],
    "addTooltip": True, "addLegend": True, "legendPosition": "right", "times": [], "addTimeMarker": False, "labels": {"show": False}, "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"}}
DATE = {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment", "params": {"field": "@timestamp", "useNormalizedOpenSearchInterval": True, "interval": "auto", "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}}}
PIE = {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True, "labels": {"show": False, "values": True, "last_level": True, "truncate": 100}}

# Findings (IP) answer "which rule fired"; events (ARCH) answer "what ran". An event that hits two rules is two findings,
# so anything counted per binary, signer or user reads the events index.
def title(*t): return "wazuh.rule.title:(" + " or ".join('"%s"' % x for x in t) + ")"
def tag(*t): return "tags:(" + " or ".join('"%s"' % x for x in t) + ")"
def act(*a): return "event.action:(" + " or ".join('"%s"' % x for x in a) + ")"
SANTA = 'wazuh.integration.name:"santa"'
KNOWN_BAD = 'wazuh.rule.tags:"santa.block"'
KNOWN_BAD_EV = '(tags:("santa-bad-hash" or "santa-bad-teamid" or "santa-vt-malicious") or wazuh.threat.enrichments.matched.field:"process.hash.sha256")'   # same thing, on events
BLOCKED, UNKNOWN, RISKY = act("execution-blocked"), tag("santa-unknown"), tag("santa-downloaded", "santa-staging")
MACOS = [("Removable media", act("disk-mounted", "disk-blocked")), ("File access policy", act("file-access-audited", "file-access-denied")),
         ("XProtect malware", act("malware-detected", "malware-remediated")), ("Gatekeeper overridden", act("gatekeeper-overridden")),
         ("Launch item added", act("launch-item-added")), ("Privacy permission (TCC) changed", act("tcc-changed")),
         ("Code signature invalidated", act("code-signature-invalidated"))]
MACOS_Q = " or ".join("(%s)" % q for _, q in MACOS)
REMOTE = act("ssh-login", "screen-sharing-attached")
HEALTH = tag("santa-down", "santa-not-lockdown")
AGENT, EXE, TEAM, USER, PARENT = "wazuh.agent.name", "process.executable", "process.code_signature.team_id", "user.name", "process.parent.executable"
def first_seen(): return {"id": "5", "enabled": True, "type": "min", "schema": "metric", "params": {"field": "@timestamp", "customLabel": "First seen"}}
def by_first(field, label): return {"id": "2", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": field, "orderBy": "5", "order": "desc", "size": 25,
    "customLabel": label, "otherBucket": False, "missingBucket": False, "missingBucketLabel": "-"}}

vis("santa-attention", "Santa: needs attention (in the selected time range)", "metric", [count, filters(3, [
    ("Known-bad binaries executed", KNOWN_BAD_EV), ("Executions blocked", BLOCKED), ("Risky unknown binaries (downloaded or run from a staging folder)", RISKY),
    ("Malware found by XProtect", act("malware-detected", "malware-remediated")), ("Santa not running", tag("santa-down"))])], METRIC, SANTA, ARCH)
vis("santa-timeline", "Santa findings over time, by kind", "histogram", [count, DATE, filters(3, [
    ("Known-bad executed", KNOWN_BAD), ("Blocked", BLOCKED), ("Risky unknown binary", RISKY), ("Unknown binary allowed", title("Santa: unknown binary allowed (Monitor mode)")),
    ("macOS security event", MACOS_Q), ("Remote access", REMOTE), ("Santa health", HEALTH)])], HIST("Findings"), SANTA)
vis("santa-threat-intel", "Threat intelligence hits: your hash and Team ID lists, the Wazuh threat feed and VirusTotal", "table",
    [cnt("Findings"), terms(2, "wazuh.rule.title", "What was found", 10), terms(3, EXE, "Binary", 5), terms(4, AGENT, "Mac", 3)], TABLE, KNOWN_BAD + " and " + SANTA)
vis("santa-blocked", "Executions Santa blocked", "table",
    [cnt("Blocks"), terms(2, EXE, "Binary", 25), terms(3, "event.reason", "Why", 1), terms(4, USER, "User", 1, missing="-"), terms(5, AGENT, "Mac", 3)], TABLE, BLOCKED, ARCH)
vis("santa-unknown-signers", "Unknown binaries by signer (Team ID): vendors you could trust with one rule", "pie",
    [count, terms(2, TEAM, "Team ID", 12, "segment", "No Team ID (unsigned or ad-hoc, e.g. Homebrew)")], PIE, UNKNOWN, ARCH)
vis("santa-unknown-binaries", "Unknown binaries Santa let run: allow the ones you trust, investigate the rest", "table",
    [cnt("Runs"), {"id": "5", "enabled": True, "type": "cardinality", "schema": "metric", "params": {"field": AGENT, "customLabel": "Macs"}},
     terms(2, EXE, "Binary", 50), terms(3, TEAM, "Team ID", 1, missing="none"), terms(4, "process.hash.sha256", "SHA-256", 1)], TABLE, UNKNOWN, ARCH)
vis("santa-unknown-newest", "Newest unknown binaries: first run in the selected time range, most recent first", "table",
    [first_seen(), cnt("Runs"), by_first(EXE, "Binary"), terms(3, TEAM, "Team ID", 1, missing="none"), terms(4, AGENT, "Mac", 3)], TABLE, UNKNOWN, ARCH)
vis("santa-unknown-parents", "What launched the unknown binaries (parent process)", "table",
    [cnt("Runs"), terms(2, PARENT, "Launched by", 20), terms(3, EXE, "Unknown binary", 3)], TABLE, UNKNOWN, ARCH)
vis("santa-signers-newest", "Newest signers: developers (Team IDs) first seen in the selected time range. Trust them, block them, or leave them", "table",
    [first_seen(), cnt("Runs"), {"id": "6", "enabled": True, "type": "cardinality", "schema": "metric", "params": {"field": EXE, "customLabel": "Binaries"}},
     by_first(TEAM, "Team ID"), terms(3, "process.code_signature.signing_id", "Example signing ID", 1), terms(4, AGENT, "Mac", 3)], TABLE, UNKNOWN, ARCH)
vis("santa-macos-timeline", "macOS security events seen by Santa, by kind", "histogram", [count, DATE, filters(3, MACOS)], HIST("Events"), MACOS_Q, ARCH)
vis("santa-macos-events", "macOS security events: what changed, and on which Mac", "table",
    [cnt("Events"), terms(2, "event.action", "Event", 25), terms(3, "file.path", "File", 3, missing="-"), terms(4, AGENT, "Mac", 3)], TABLE, MACOS_Q, ARCH)
vis("santa-remote-access", "Remote access to Macs: SSH logins, failures and Screen Sharing", "table",
    [cnt("Events"), terms(2, "event.action", "Event", 5), terms(3, "event.outcome", "Result", 2, missing="-"), terms(4, "source.address", "From", 5, missing="-"), terms(5, AGENT, "Mac", 3)], TABLE, REMOTE, ARCH)
vis("santa-health", "Santa health by Mac (down, or not enforcing in Lockdown mode)", "table",
    [cnt("Reports"), {"id": "4", "enabled": True, "type": "max", "schema": "metric", "params": {"field": "@timestamp", "customLabel": "Last reported"}},
     terms(2, AGENT, "Mac", 50), terms(3, "event.code", "Mode", 2, missing="not running")], TABLE, HEALTH, ARCH)
objs.append({"id": "santa-high-findings", "type": "search", "attributes": {"title": "Santa findings at level medium and above", "description": "", "hits": 0,
    "columns": [AGENT, "wazuh.rule.level", "wazuh.rule.title", EXE], "sort": [["@timestamp", "desc"]], "version": 1,
    "kibanaSavedObjectMeta": {"searchSourceJSON": ss(SANTA + " and wazuh.rule.level:(medium or high or critical)")}}, "references": REF})
controls("santa-controls", ARCH, [("Mac", AGENT), ("User", USER), ("Signer (Team ID)", TEAM)])

md("santa-md-intro", "### Santa: security overview\nWhat Santa reported from your Macs. **Top row should be all zeros.** Anything in *Known-bad* or *Risky unknown* deserves a look today; "
   "unknown binaries are your to-do list before Lockdown. Related: [execution telemetry and Lockdown readiness](/app/dashboards#/view/santa-telemetry).")
md("santa-md-threats", "#### Threats and blocks\nKnown-bad hits are blocked by the `santa-block` active response within a few minutes. A block with reason `REASON_BINARY` means a hash rule; `REASON_UNKNOWN` means Lockdown stopped something with no rule.")
md("santa-md-unknown", "#### Unknown binaries: the path to Lockdown\nEverything here ran only because Santa is in Monitor mode. Trust a whole vendor by adding its Team ID to `agent/trusted-teamids` and re-running `install-agent.sh`; binaries with no Team ID need a hash or signing-ID rule, or an investigation.")
md("santa-md-macos", "#### macOS security events and remote access\nChanges macOS itself reported through Santa: new launch items (persistence), privacy permission grants, Gatekeeper overrides, removable media, XProtect detections, SSH and Screen Sharing.")
dash("santa-overview", "Santa: security overview", "Findings and events from the santa-wazuh integration (Wazuh 5)",
     [("santa-md-intro", "visualization", 0, 0, 28, 5), ("santa-controls", "visualization", 28, 0, 20, 5),
      ("santa-attention", "visualization", 0, 5, 48, 8), ("santa-timeline", "visualization", 0, 13, 48, 13),
      ("santa-md-threats", "visualization", 0, 26, 48, 3), ("santa-threat-intel", "visualization", 0, 29, 24, 14), ("santa-blocked", "visualization", 24, 29, 24, 14),
      ("santa-md-unknown", "visualization", 0, 43, 48, 3), ("santa-unknown-binaries", "visualization", 0, 46, 31, 18), ("santa-unknown-signers", "visualization", 31, 46, 17, 18),
      ("santa-unknown-newest", "visualization", 0, 64, 26, 14), ("santa-unknown-parents", "visualization", 26, 64, 22, 14),
      ("santa-signers-newest", "visualization", 0, 78, 48, 12),
      ("santa-md-macos", "visualization", 0, 90, 48, 3), ("santa-macos-timeline", "visualization", 0, 93, 24, 14), ("santa-macos-events", "visualization", 24, 93, 24, 14),
      ("santa-remote-access", "visualization", 0, 107, 28, 12), ("santa-health", "visualization", 28, 107, 20, 12),
      ("santa-high-findings", "search", 0, 119, 48, 14)])
main = objs[:]; objs.clear()

# ---- Telemetry dashboard: every execution. Wazuh 5 indexes all events, so no archives setup is needed. ----
E = 'event.dataset:"santa.execution"'
NORULE = E + " and " + UNKNOWN
MIX = [("Apple platform binary", E + ' and event.reason:"REASON_PLATFORM"'),
       ("Allowed by a Santa rule", E + ' and event.outcome:"success" and not event.reason:("REASON_PLATFORM" or "REASON_UNKNOWN")'),
       ("No rule: Lockdown would block this", NORULE), ("Blocked", BLOCKED)]
md("santa-md-telemetry", "### Santa: execution telemetry and Lockdown readiness\nEvery process execution Santa saw, not only the findings. "
   "The **No rule** share is what Lockdown mode would block today: drive it toward zero with allow rules before switching `ClientMode` to 2. Related: [security overview](/app/dashboards#/view/santa-overview).")
controls("santa-exec-controls", ARCH, [("Mac", AGENT), ("User", USER)])
ratio("santa-exec-lockdown-rate", "Share of executions Lockdown would block (target: 0%)", "metric", "of executions have no Santa rule", NORULE, E, ARCH)
ratio("santa-exec-lockdown-trend", "Lockdown block rate over time: should fall as you add allow rules", "timeseries", "No-rule share of executions", NORULE, E, ARCH)
vis("santa-exec-totals", "Executions in the selected time range", "metric", [count, filters(3, [("Executions seen", E)] + MIX)], METRIC, E, ARCH)
pct = HIST("Share of executions"); pct["valueAxes"][0]["scale"]["mode"] = "percentage"; pct["seriesParams"][0]["mode"] = "stacked"
vis("santa-exec-mix", "Execution mix over time (the 'No rule' band is what Lockdown would block)", "histogram", [count, DATE, filters(3, MIX)], pct, E, ARCH)
vis("santa-exec-volume", "Executions over time, by Mac", "histogram", [count, DATE, terms(3, AGENT, "Mac", 10, "group")], HIST("Executions"), E, ARCH)
vis("santa-exec-norule", "No-rule binaries by number of runs: allow these first for the biggest drop", "table",
    [cnt("Runs"), terms(2, EXE, "Binary", 50), terms(3, TEAM, "Team ID", 1, missing="none"), terms(4, AGENT, "Mac", 3)], TABLE, NORULE, ARCH)
vis("santa-exec-top", "Most-run binaries and why Santa allowed them", "table",
    [cnt("Runs"), terms(2, EXE, "Binary", 50), terms(3, "event.reason", "Santa's reason", 1)], TABLE, E, ARCH)
vis("santa-exec-users", "Executions by user and Mac", "table", [cnt("Runs"), terms(2, USER, "User", 15), terms(3, AGENT, "Mac", 5)], TABLE, E, ARCH)
vis("santa-exec-parents", "What launches no-rule binaries (parent process)", "table",
    [cnt("Runs"), terms(2, PARENT, "Launched by", 20), terms(3, EXE, "Binary", 3)], TABLE, NORULE, ARCH)
dash("santa-telemetry", "Santa: execution telemetry and Lockdown readiness", "Every execution Santa reported (Wazuh 5 events index)",
     [("santa-md-telemetry", "visualization", 0, 0, 28, 5), ("santa-exec-controls", "visualization", 28, 0, 20, 5),
      ("santa-exec-lockdown-rate", "visualization", 0, 5, 14, 10), ("santa-exec-lockdown-trend", "visualization", 14, 5, 34, 10),
      ("santa-exec-totals", "visualization", 0, 15, 48, 8),
      ("santa-exec-mix", "visualization", 0, 23, 28, 14), ("santa-exec-volume", "visualization", 28, 23, 20, 14),
      ("santa-exec-norule", "visualization", 0, 37, 28, 18), ("santa-exec-parents", "visualization", 28, 37, 20, 18),
      ("santa-exec-top", "visualization", 0, 55, 28, 16), ("santa-exec-users", "visualization", 28, 55, 20, 16)])
tele = objs[:]
import os
d = os.path.dirname(os.path.abspath(__file__))
for name, o in (("santa-overview.ndjson", main), ("santa-telemetry.ndjson", tele)):
    open(os.path.join(d, name), "w").write("".join(json.dumps(x, separators=(",", ":")) + "\n" for x in o))
    print(name, len(o), "objects")
