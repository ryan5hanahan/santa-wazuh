"""Generates santa-overview.ndjson and santa-telemetry.ndjson next to this file. Run: python3 dashboards/build.py"""
import json, sys
IP = 'wazuh-alerts-*'           # stock Wazuh index-pattern id
objs = []
ARCH = 'wazuh-archives-*'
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
    p = {"id": id, "type": panel, "time_field": "timestamp", "index_pattern": pattern, "default_index_pattern": pattern, "default_timefield": "timestamp",
         "interval": "", "axis_position": "left", "axis_formatter": "percent", "axis_scale": "normal", "show_legend": 0, "show_grid": 1, "isModelInvalid": False,
         "time_range_mode": "entire_time_range", "background_color_rules": [{"id": "r1"}],
         "series": [{"id": "s1", "label": label, "color": "#E7664C", "split_mode": "everything", "formatter": "percent", "chart_type": "line", "line_width": 2,
                     "point_size": 0, "fill": 0.2, "stacked": "none", "separate_axis": 0, "axis_position": "right",
                     "metrics": [{"id": "m1", "type": "filter_ratio", "numerator": q(numerator), "denominator": q(denominator)}]}]}
    objs.append({"id": id, "type": "visualization", "attributes": {"title": title, "uiStateJSON": "{}", "description": "", "version": 1,
        "visState": json.dumps({"title": title, "type": "metrics", "aggs": [], "params": p}),
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}, "references": []})
def dash(id, title, desc, layout):
    panels = [{"version": "2.19.0", "panelIndex": str(i), "embeddableConfig": ({"hidePanelTitles": True} if pid.startswith("santa-md-") else {}),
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
DATE = {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment", "params": {"field": "timestamp", "useNormalizedOpenSearchInterval": True, "interval": "auto", "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}}}
PIE = {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True, "labels": {"show": False, "values": True, "last_level": True, "truncate": 100}}

X = "data.execution.target."
KNOWN_BAD, UNKNOWN, RISKY = ids(100614, 100618, 100619, 100711, 100713), ids(100615, 100616, 100617), ids(100616, 100617)
MACOS = [("Removable media", ids(100620, 100621)), ("File access policy", ids(100630, 100631)), ("XProtect malware", ids(100640, 100641)),
         ("Gatekeeper overridden", ids(100650)), ("Launch item added", ids(100660)), ("Privacy permission (TCC) changed", ids(100670, 100671)),
         ("Code signature invalidated", ids(100680))]
MACOS_Q = "rule.id:(" + " or ".join(str(i) for i in (100620, 100621, 100630, 100631, 100640, 100641, 100650, 100660, 100670, 100671, 100680)) + ")"
REMOTE = ids(100690, 100691, 100692, 100695)

vis("santa-attention", "Santa: needs attention (in the selected time range)", "metric", [count, filters(3, [
    ("Known-bad binaries executed", KNOWN_BAD), ("Executions blocked", "rule.groups:santa_deny"),
    ("Risky unknown binaries (downloaded or run from a staging folder)", RISKY), ("VirusTotal: suspicious", ids(100712)),
    ("Malware found by XProtect", ids(100640, 100641)), ("Santa not running", ids(100701))])], METRIC, "rule.groups:santa")
vis("santa-timeline", "Santa alerts over time, by kind", "histogram", [count, DATE, filters(3, [
    ("Known-bad executed", KNOWN_BAD), ("Blocked", "rule.groups:santa_deny"), ("Risky unknown binary", RISKY), ("Unknown binary allowed", ids(100615)),
    ("VirusTotal suspicious", ids(100712)), ("macOS security event", MACOS_Q), ("Remote access", REMOTE), ("Santa health", ids(100701, 100702))])], HIST("Alerts"), "rule.groups:santa")
vis("santa-unknown-signers", "Unknown binaries by signer (Team ID): vendors you could trust with one rule", "pie",
    [count, terms(2, X + "code_signature.team_id", "Team ID", 12, "segment", "No Team ID (unsigned or ad-hoc, e.g. Homebrew)")], PIE, UNKNOWN)
vis("santa-unknown-binaries", "Unknown binaries Santa let run: allow the ones you trust, investigate the rest", "table",
    [cnt("Runs"), {"id": "5", "enabled": True, "type": "cardinality", "schema": "metric", "params": {"field": "agent.name", "customLabel": "Macs"}},
     terms(2, X + "executable.path", "Binary", 50), terms(3, X + "code_signature.team_id", "Team ID", 1, missing="none"), terms(4, X + "executable.hash.hash", "SHA-256", 1)], TABLE, UNKNOWN)
vis("santa-blocked", "Executions Santa blocked", "table",
    [cnt("Blocks"), terms(2, X + "executable.path", "Binary", 25), terms(3, "data.execution.reason", "Why", 1), terms(4, X + "effective_user.name", "User", 1, missing="-"), terms(5, "agent.name", "Mac", 3)], TABLE, "rule.groups:santa_deny")
vis("santa-threat-intel", "Threat intelligence hits: your hash and Team ID lists, MalwareBazaar and VirusTotal", "table",
    [cnt("Alerts"), terms(2, "rule.description", "What was found", 25), terms(3, "rule.level", "Level", 1), terms(4, "agent.name", "Mac", 3)], TABLE, "rule.id:(100614 or 100618 or 100619 or 100711 or 100712 or 100713)")
vis("santa-macos-timeline", "macOS security events seen by Santa, by kind", "histogram", [count, DATE, filters(3, MACOS)], HIST("Events"), MACOS_Q)
vis("santa-macos-events", "macOS security events: what changed, and on which Mac", "table",
    [cnt("Events"), terms(2, "rule.description", "Event", 25), terms(3, "rule.level", "Level", 1), terms(4, "agent.name", "Mac", 3)], TABLE, MACOS_Q)
vis("santa-remote-access", "Remote access to Macs: SSH logins, failures and Screen Sharing", "table",
    [cnt("Events"), terms(2, "rule.description", "Event", 20), terms(3, "agent.name", "Mac", 3)], TABLE, REMOTE)
vis("santa-health", "Santa health by Mac (down, or not enforcing in Lockdown mode)", "table",
    [cnt("Reports"), {"id": "4", "enabled": True, "type": "max", "schema": "metric", "params": {"field": "timestamp", "customLabel": "Last reported"}},
     terms(2, "agent.name", "Mac", 50), terms(3, "rule.description", "State", 2)], TABLE, ids(100701, 100702))
objs.append({"id": "santa-high-alerts", "type": "search", "attributes": {"title": "Santa alerts at level 7 and above", "description": "", "hits": 0,
    "columns": ["agent.name", "rule.level", "rule.description"], "sort": [["timestamp", "desc"]], "version": 1,
    "kibanaSavedObjectMeta": {"searchSourceJSON": ss("rule.groups:santa and rule.level >= 7")}}, "references": REF})

vis("santa-unknown-parents", "What launched the unknown binaries (parent process)", "table",
    [cnt("Runs"), terms(2, "data.execution.instigator.executable.path", "Launched by", 20), terms(3, X + "executable.path", "Unknown binary", 3)], TABLE, UNKNOWN)

controls("santa-controls", IP, [("Mac", "agent.name"), ("User", X + "effective_user.name"), ("Signer (Team ID)", X + "code_signature.team_id")])
vis("santa-unknown-newest", "Newest unknown binaries: first run in the selected time range, most recent first", "table",
    [{"id": "5", "enabled": True, "type": "min", "schema": "metric", "params": {"field": "timestamp", "customLabel": "First seen"}}, cnt("Runs"),
     {"id": "2", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": X + "executable.path", "orderBy": "5", "order": "desc", "size": 25,
      "customLabel": "Binary", "otherBucket": False, "missingBucket": False, "missingBucketLabel": "-"}},
     terms(3, X + "code_signature.team_id", "Team ID", 1, missing="none"), terms(4, "agent.name", "Mac", 3)], TABLE, UNKNOWN)

vis("santa-signers-newest", "Newest signers: developers (Team IDs) first seen in the selected time range. Trust them, block them, or leave them", "table",
    [{"id": "5", "enabled": True, "type": "min", "schema": "metric", "params": {"field": "timestamp", "customLabel": "First seen"}}, cnt("Runs"),
     {"id": "6", "enabled": True, "type": "cardinality", "schema": "metric", "params": {"field": X + "executable.path", "customLabel": "Binaries"}},
     {"id": "2", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": X + "code_signature.team_id", "orderBy": "5", "order": "desc", "size": 25,
      "customLabel": "Team ID", "otherBucket": False, "missingBucket": False, "missingBucketLabel": "-"}},
     terms(3, X + "code_signature.signing_id", "Example signing ID", 1), terms(4, "agent.name", "Mac", 3)], TABLE, UNKNOWN)

md("santa-md-intro", "### Santa: security overview\nAlerts from Santa on your Macs. **Top row should be all zeros.** Anything in *Known-bad* or *Risky unknown* deserves a look today; "
   "*Unknown binary allowed* is your to-do list before Lockdown. Related: [execution telemetry and Lockdown readiness](/app/dashboards#/view/santa-telemetry), [endpoint security with Wazuh's own checks](/app/dashboards#/view/santa-endpoint).")
md("santa-md-threats", "#### Threats and blocks\nKnown-bad hits were blocked and killed automatically by the `santa-block` active response. A block with reason `REASON_BINARY` means a hash rule; `REASON_UNKNOWN` means Lockdown stopped something with no rule.")
md("santa-md-unknown", "#### Unknown binaries: the path to Lockdown\nEverything here ran only because Santa is in Monitor mode. Trust a whole vendor by adding its Team ID to `agent/trusted-teamids` and re-running `install-agent.sh`; binaries with no Team ID need a hash or signing-ID rule, or an investigation.")
md("santa-md-macos", "#### macOS security events and remote access\nChanges macOS itself reported through Santa: new launch items (persistence), privacy permission grants, Gatekeeper overrides, removable media, XProtect detections, SSH and Screen Sharing.")

layout = [("santa-md-intro", "visualization", 0, 0, 28, 5), ("santa-controls", "visualization", 28, 0, 20, 5),
          ("santa-attention", "visualization", 0, 5, 48, 8), ("santa-timeline", "visualization", 0, 13, 48, 13),
          ("santa-md-threats", "visualization", 0, 26, 48, 3), ("santa-threat-intel", "visualization", 0, 29, 24, 14), ("santa-blocked", "visualization", 24, 29, 24, 14),
          ("santa-md-unknown", "visualization", 0, 43, 48, 3), ("santa-unknown-binaries", "visualization", 0, 46, 31, 18), ("santa-unknown-signers", "visualization", 31, 46, 17, 18),
          ("santa-unknown-newest", "visualization", 0, 64, 26, 14), ("santa-unknown-parents", "visualization", 26, 64, 22, 14),
          ("santa-signers-newest", "visualization", 0, 78, 48, 12),
          ("santa-md-macos", "visualization", 0, 90, 48, 3), ("santa-macos-timeline", "visualization", 0, 93, 24, 14), ("santa-macos-events", "visualization", 24, 93, 24, 14),
          ("santa-remote-access", "visualization", 0, 107, 28, 12), ("santa-health", "visualization", 28, 107, 20, 12),
          ("santa-high-alerts", "search", 0, 119, 48, 14)]
dash("santa-overview", "Santa: security overview", "Alerts from the santa-wazuh integration", layout)
main = objs[:]; objs.clear()

# ---- Telemetry dashboard: every execution, from the archives index (needs logall_json + archives indexing) ----
E = "data.execution.decision:*"
NORULE = "data.execution.decision:DECISION_ALLOW and data.execution.reason:REASON_UNKNOWN"
MIX = [("Apple platform binary", "data.execution.reason:REASON_PLATFORM"),
       ("Allowed by a Santa rule", "data.execution.decision:(DECISION_ALLOW or DECISION_ALLOW_COMPILER) and not data.execution.reason:(REASON_PLATFORM or REASON_UNKNOWN)"),
       ("No rule: Lockdown would block this", NORULE), ("Blocked", "data.execution.decision:DECISION_DENY")]
md("santa-md-telemetry", "### Santa: execution telemetry and Lockdown readiness\nEvery process execution Santa saw, not only the alerts. "
   "The **No rule** share is what Lockdown mode would block today: drive it toward zero with allow rules before switching `ClientMode` to 2. Related: [security overview](/app/dashboards#/view/santa-overview).")
controls("santa-exec-controls", ARCH, [("Mac", "agent.name"), ("User", X + "effective_user.name")])
ratio("santa-exec-lockdown-rate", "Share of executions Lockdown would block (target: 0%)", "metric", "of executions have no Santa rule", NORULE, E, ARCH)
ratio("santa-exec-lockdown-trend", "Lockdown block rate over time: should fall as you add allow rules", "timeseries", "No-rule share of executions", NORULE, E, ARCH)
vis("santa-exec-totals", "Executions in the selected time range", "metric", [count, filters(3, [("Executions seen", E)] + MIX)], METRIC, E, ARCH)
pct = HIST("Share of executions"); pct["valueAxes"][0]["scale"]["mode"] = "percentage"; pct["seriesParams"][0]["mode"] = "stacked"
vis("santa-exec-mix", "Execution mix over time (the 'No rule' band is what Lockdown would block)", "histogram", [count, DATE, filters(3, MIX)], pct, E, ARCH)
vis("santa-exec-volume", "Executions over time, by Mac", "histogram", [count, DATE, terms(3, "agent.name", "Mac", 10, "group")], HIST("Executions"), E, ARCH)
vis("santa-exec-norule", "No-rule binaries by number of runs: allow these first for the biggest drop", "table",
    [cnt("Runs"), terms(2, X + "executable.path", "Binary", 50), terms(3, X + "code_signature.team_id", "Team ID", 1, missing="none"), terms(4, "agent.name", "Mac", 3)], TABLE, NORULE, ARCH)
vis("santa-exec-top", "Most-run binaries and why Santa allowed them", "table",
    [cnt("Runs"), terms(2, X + "executable.path", "Binary", 50), terms(3, "data.execution.reason", "Santa's reason", 1)], TABLE, E, ARCH)
vis("santa-exec-users", "Executions by user and Mac", "table",
    [cnt("Runs"), terms(2, X + "effective_user.name", "User", 15), terms(3, "agent.name", "Mac", 5)], TABLE, E, ARCH)
vis("santa-exec-parents", "What launches no-rule binaries (parent process)", "table",
    [cnt("Runs"), terms(2, "data.execution.instigator.executable.path", "Launched by", 20), terms(3, X + "executable.path", "Binary", 3)], TABLE, NORULE, ARCH)
dash("santa-telemetry", "Santa: execution telemetry and Lockdown readiness", "Every execution Santa reported (archives index)",
     [("santa-md-telemetry", "visualization", 0, 0, 28, 5), ("santa-exec-controls", "visualization", 28, 0, 20, 5),
      ("santa-exec-lockdown-rate", "visualization", 0, 5, 14, 10), ("santa-exec-lockdown-trend", "visualization", 14, 5, 34, 10),
      ("santa-exec-totals", "visualization", 0, 15, 48, 8),
      ("santa-exec-mix", "visualization", 0, 23, 28, 14), ("santa-exec-volume", "visualization", 28, 23, 20, 14),
      ("santa-exec-norule", "visualization", 0, 37, 28, 18), ("santa-exec-parents", "visualization", 28, 37, 20, 18),
      ("santa-exec-top", "visualization", 0, 55, 28, 16), ("santa-exec-users", "visualization", 28, 55, 20, 16)])
tele = objs[:]; objs.clear()

# ---- Endpoint dashboard: Santa next to Wazuh's own endpoint signals, for every agent (Macs and others) ----
SIG = [("Santa: known-bad executed", KNOWN_BAD), ("Santa: risky unknown binary", RISKY),
       ("Rootcheck anomaly", "rule.groups:rootcheck and not rule.groups:santa"), ("File integrity change", "rule.groups:syscheck"),
       ("Vulnerability found", "rule.groups:vulnerability-detector and data.vulnerability.status:Active")]
ANY = " or ".join(f"({q})" for _, q in SIG)
md("santa-md-endpoint", "### Endpoint security: Santa and Wazuh together\nSanta's malware signals next to Wazuh's own checks (rootcheck, file integrity, vulnerabilities), for every agent. "
   "A host that shows up in several columns at once is the one to look at first. Santa columns are Macs only. "
   "Related: [Santa security overview](/app/dashboards#/view/santa-overview).")
controls("santa-endpoint-controls", IP, [("Host", "agent.name")])
vis("santa-endpoint-totals", "Endpoint signals in the selected time range", "metric", [count, filters(3, SIG)], METRIC, ANY)
vis("santa-endpoint-hosts", "Signals by host: which machines need attention, and for what", "histogram",
    [count, terms(2, "agent.name", "Host", 25, "segment"), filters(3, SIG)], HIST("Alerts"), ANY)
vis("santa-endpoint-timeline", "Endpoint signals over time", "histogram", [count, DATE, filters(3, SIG)], HIST("Alerts"), ANY)
vis("santa-endpoint-rootcheck", "Rootcheck: rootkit and anomaly findings", "table",
    [cnt("Alerts"), terms(2, "data.title", "Finding", 25), terms(3, "agent.name", "Host", 5)], TABLE, SIG[2][1])
vis("santa-endpoint-fim", "File integrity: files added, changed or deleted", "table",
    [cnt("Changes"), terms(2, "syscheck.path", "File", 25), terms(3, "syscheck.event", "Change", 3), terms(4, "agent.name", "Host", 5)], TABLE, SIG[3][1])
vis("santa-endpoint-vulns", "Vulnerabilities found (still open when reported)", "table",
    [cnt("Alerts"), terms(2, "data.vulnerability.cve", "CVE", 25), terms(3, "data.vulnerability.package.name", "Package", 1),
     terms(4, "data.vulnerability.severity", "Severity", 1), terms(5, "agent.name", "Host", 5)], TABLE, SIG[4][1])
objs.append(next(o for o in main if o["id"] == "santa-threat-intel"))
dash("santa-endpoint", "Endpoint security: Santa and Wazuh together", "Santa malware signals beside rootcheck, file integrity and vulnerabilities",
     [("santa-md-endpoint", "visualization", 0, 0, 28, 5), ("santa-endpoint-controls", "visualization", 28, 0, 20, 5),
      ("santa-endpoint-totals", "visualization", 0, 5, 48, 8),
      ("santa-endpoint-hosts", "visualization", 0, 13, 24, 14), ("santa-endpoint-timeline", "visualization", 24, 13, 24, 14),
      ("santa-threat-intel", "visualization", 0, 27, 24, 14), ("santa-endpoint-rootcheck", "visualization", 24, 27, 24, 14),
      ("santa-endpoint-fim", "visualization", 0, 41, 24, 14), ("santa-endpoint-vulns", "visualization", 24, 41, 24, 14)])
endp = objs[:]
import os
d = os.path.dirname(os.path.abspath(__file__))
for name, o in (("santa-overview.ndjson", main), ("santa-telemetry.ndjson", tele), ("santa-endpoint.ndjson", endp)):
    open(os.path.join(d, name), "w").write("".join(json.dumps(x, separators=(",", ":")) + "\n" for x in o))
    print(name, len(o), "objects")
