#!/usr/bin/env python3
"""Santa for Wazuh 5: installs and maintains the integration through the Wazuh indexer API.

  santa5.py apply                         install or update decoders, lists, rules, detector and the block response
  santa5.py list show|add|remove <list> [value] [note]    lists: santa_bad_sha256, santa_bad_teamids
  santa5.py vt                            look up new unknown hashes in VirusTotal (run from cron)
  santa5.py sync-config <dir> [MONITOR|LOCKDOWN] [trusted-teamids file]
                                          write the lists as a Moroz (Santa sync server) config; see sync/README.md
  santa5.py logtest <location> <event>    show how an event is decoded and which rules it hits
  santa5.py selftest

Connection (environment): SANTA5_INDEXER (default https://127.0.0.1:9200), SANTA5_USER (admin),
SANTA5_PASSWORD, and SANTA5_CA (CA file) or SANTA5_INSECURE=1. VirusTotal: VT_API_KEY.
Standard library only.
"""
import base64, getpass, json, os, re, ssl, sys, time, urllib.error, urllib.request

CM, AUTHOR = '/_plugins/_content_manager', 'santa-wazuh'
URL = os.environ.get('SANTA5_INDEXER', 'https://127.0.0.1:9200')
STATE = os.environ.get('SANTA5_STATE', os.path.expanduser('~/.santa5-vt.json'))
VALID = {'santa_bad_sha256': r'[0-9a-f]{64}', 'santa_bad_teamids': r'[A-Z0-9]{10}', 'santa_vt_malicious': r'[0-9a-f]{64}'}

# ---- VirusTotal budget (defaults: free public API). Same policy as the Wazuh 4 integration. ----
MALICIOUS_THRESHOLD = 5            # engines that must flag a file before it is blocked
PER_MINUTE, PER_DAY = 4, 500
LOW_PER_MINUTE, LOW_PER_DAY = 3, 400   # share open to ordinary unknowns; the rest is kept for downloaded/staged binaries
RECHECK = {'clean': 30 * 86400, 'unknown': 86400, 'suspicious': 86400, 'malicious': 30 * 86400, 'failed': 600}
VT_API = os.environ.get('SANTA_VT_API', 'https://www.virustotal.com/api/v3/files/')

_auth = None


def call(method, path, body=None, ok=(200, 201)):
    global _auth
    if _auth is None:
        pw = os.environ.get('SANTA5_PASSWORD') or getpass.getpass('Wazuh indexer password: ')
        _auth = 'Basic ' + base64.b64encode(f"{os.environ.get('SANTA5_USER', 'admin')}:{pw}".encode()).decode()
    ctx = ssl.create_default_context(cafile=os.environ.get('SANTA5_CA'))
    if os.environ.get('SANTA5_INSECURE') == '1':
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    req = urllib.request.Request(URL + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={'Authorization': _auth, 'Content-Type': 'application/json'})
    for attempt in range(6):
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=120) as r:
                status, text = r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            status, text = e.code, e.read().decode()
        if status != 429:   # 429: the indexer is briefly out of memory or holding the content lock
            break
        time.sleep(10)
    try:
        data = json.loads(text)
    except ValueError:
        data = {'raw': text}
    # The Content Manager answers 200 with an inner status when the Engine refuses something.
    inner = data.get('status') if isinstance(data, dict) and isinstance(data.get('status'), int) else status
    if ok and (status not in ok or inner not in ok):
        sys.exit(f'{method} {path} failed ({status}): {text[:800]}')
    return data


def find(kind, field, value, space='draft'):
    """Document of a content resource (integrations, decoders, kvdbs, rules) in a space, or None."""
    hits = call('POST', f'/wazuh-threatintel-{kind}*/_search', {'size': 1, '_source': {'excludes': ['yaml']}, 'query': {'bool': {'filter': [
        {'term': {'space.name': space}}, {'term': {field: value}}]}}})['hits']['hits']
    return hits[0]['_source']['document'] if hits else None


def meta(title, description=''):
    return {'title': title, 'author': AUTHOR, 'description': description or title, 'documentation': 'https://github.com/ryan5hanahan/santa-wazuh', 'references': []}


def upsert(kind, field, value, resource, integration):
    doc = find(kind, field, value)
    if doc:
        call('PUT', f'{CM}/{kind}/{doc["id"]}', {'resource': resource})
        return doc['id']
    return call('POST', f'{CM}/{kind}', {'integration': integration, 'resource': resource})['message']


def promote():
    """Draft -> test -> custom. ponytail: promotes everything waiting in those spaces, not only Santa's content."""
    for space in ('draft', 'test'):
        call('POST', f'/wazuh-threatintel-*/_refresh', ok=None)
        changes = call('GET', f'{CM}/promote?space={space}')['changes']
        if any(changes.values()):
            call('POST', f'{CM}/promote', {'space': space, 'changes': changes})


def apply():
    import content
    integ = find('integrations', 'document.metadata.title', 'santa')
    iid = integ['id'] if integ else call('POST', f'{CM}/integrations', {'resource': {
        'metadata': meta('santa', 'Santa (northpole.dev) binary authorization telemetry from macOS agents'), 'category': 'security', 'enabled': True}})['message']
    for name in content.KVDBS:  # created once; never overwritten, they hold your entries
        if not find('kvdbs', 'document.metadata.title', name):
            call('POST', f'{CM}/kvdbs', {'integration': iid, 'resource': {'metadata': meta(name), 'enabled': True,
                 'content': {'placeholder': 'the Engine requires at least one entry'}}})
    ids = {}
    for d in content.DECODERS:
        res = {k: v for k, v in d.items() if k != 'title'} | {'enabled': True, 'metadata': meta(d['title'])}
        ids[d['name']] = upsert('decoders', 'document.name', d['name'], res, iid)
    rules = [upsert('rules', 'document.metadata.title', r['metadata']['title'], r, iid) for r in content.RULES]

    root, custom = ids['decoder/santa-root/0'], find('policies', 'space.name', 'custom', 'custom') or {}
    if custom.get('root_decoder') not in (None, '', root):
        sys.exit(f"The custom space already has a root decoder ({custom['root_decoder']}). Wazuh 5 allows one per space: "
                 "parent Santa's decoders under yours (manager/content.py) instead of installing santa-root.")
    feed = True
    for enrich in (['hash_sha256'], []):   # Wazuh's threat intelligence feed, matched against process.hash.sha256
        r = call('PUT', f'{CM}/policy/draft', {'resource': {
            'metadata': meta('Custom policy', 'Custom content, including Santa'), 'root_decoder': root, 'enrichments': enrich,
            'enabled': True, 'index_unclassified_events': False, 'index_discarded_events': False}}, ok=None)
        if r.get('status') == 200:
            break
        if 'Invalid enrichment' not in str(r.get('message')):
            sys.exit(f'Updating the draft policy failed: {r}')
        feed = False   # a new indexer has not downloaded the feed yet
    promote()

    # Detector: turns rule matches into findings. Wazuh only creates these for its own integrations.
    det = {'type': 'detector', 'name': 'santa', 'detector_type': 'santa', 'enabled': True, 'threat_intel_enabled': False,
           'schedule': {'period': {'interval': 1, 'unit': 'MINUTES'}}, 'triggers': [],
           'inputs': [{'detector_input': {'description': 'Santa', 'indices': ['wazuh-events-v5-security'],
                                          'custom_rules': [{'id': r} for r in rules], 'pre_packaged_rules': []}}]}
    hits = call('POST', '/_plugins/_security_analytics/detectors/_search', {'size': 100, 'query': {'match_all': {}}})['hits']['hits']
    old = [h['_id'] for h in hits if h['_source'].get('name') == 'santa']
    call('PUT', f'/_plugins/_security_analytics/detectors/{old[0]}', det) if old else call('POST', '/_plugins/_security_analytics/detectors', det)

    # Active response: channel = what to run on the agent, monitor = when.
    chans = call('GET', '/_plugins/_notifications/configs?config_type=active_response&max_items=1000').get('config_list', [])
    chan = next((c['config_id'] for c in chans if c['config']['name'] == 'santa-block'), None) or call('POST', '/_plugins/_notifications/configs', {'config': {
        'name': 'santa-block', 'description': 'Block in Santa what the finding identified, and kill the process', 'config_type': 'active_response', 'is_enabled': True,
        'active_response': {'type': 'stateless', 'executable': 'santa-block.sh', 'location': 'local'}}})['config_id']
    mon = {'type': 'monitor', 'name': 'santa-block', 'monitor_type': 'active_response_monitor', 'enabled': True,
           'schedule': {'period': {'interval': 1, 'unit': 'MINUTES'}},
           'inputs': [{'doc_level_input': {'description': 'Santa known-bad findings', 'indices': ['wazuh-findings-v5-security'],
                                           'queries': [{'id': 'santa-block', 'name': 'santa-block', 'query': 'wazuh.rule.tags:"santa.block"', 'tags': []}]}}],
           'triggers': [{'document_level_trigger': {'name': 'santa-block', 'severity': '1', 'condition': {'script': {'source': 'query[name=santa-block]', 'lang': 'painless'}},
                         'actions': [{'name': 'santa-block', 'destination_id': chan, 'subject_template': {'source': 'santa-block'},
                                      'message_template': {'source': '{{ctx.alerts.0.related_doc_ids}}'},
                                      'action_execution_policy': {'action_execution_scope': {'per_alert': {'actionable_alerts': []}}}}]}}]}
    hits = call('POST', '/_plugins/_alerting/monitors/_search', {'size': 100, 'query': {'match_all': {}}})['hits']['hits']
    old = [h['_id'] for h in hits if h['_source'].get('name') == 'santa-block']
    call('PUT', f'/_plugins/_alerting/monitors/{old[0]}', mon) if old else call('POST', '/_plugins/_alerting/monitors', mon)
    if not feed:
        print('NOTE: the Wazuh threat intelligence feed is not loaded yet; hash matching against it is off. Run apply again later.')
    print(f'Santa content applied: {len(content.DECODERS)} decoders, {len(content.KVDBS)} lists, {len(rules)} rules, detector and block response.')


def kvdb_edit(name, change):
    """change(content dict) -> True if it modified it. Saves and promotes only then."""
    if name not in VALID:
        sys.exit(f'Unknown list {name}. Lists: {", ".join(VALID)}')
    doc = find('kvdbs', 'document.metadata.title', name) or sys.exit(f'{name} not found: run `santa5.py apply` first.')
    content = doc['content']
    if change(content):
        call('PUT', f'{CM}/kvdbs/{doc["id"]}', {'resource': {'metadata': meta(name), 'enabled': True, 'content': content}})
        promote()
    return content


def list_cmd(op, name, value=None, note=''):
    if op != 'show' and not re.fullmatch(VALID.get(name, ''), value or ''):
        sys.exit(f'{value!r} is not a valid entry for {name}')

    def change(c):
        if op == 'add' and value not in c:
            c[value] = note or time.strftime('added %Y-%m-%d'); return True
        if op == 'remove' and value in c:
            del c[value]; return True
    for k, v in sorted(kvdb_edit(name, change if op in ('add', 'remove') else lambda c: False).items()):
        if k != 'placeholder':
            print(k, v)


# ---- VirusTotal ----
def verdict(stats):
    """VirusTotal last_analysis_stats (None if VT has never seen the hash) -> verdict."""
    if stats is None:
        return 'unknown'
    if stats.get('malicious', 0) >= MALICIOUS_THRESHOLD:
        return 'malicious'
    return 'suspicious' if stats.get('malicious', 0) or stats.get('suspicious', 0) else 'clean'


def within_budget(lookups, now, priority):
    minute, day = sum(t > now - 60 for t in lookups), sum(t > now - 86400 for t in lookups)
    return minute < (PER_MINUTE if priority else LOW_PER_MINUTE) and day < (PER_DAY if priority else LOW_PER_DAY)


def vt_lookup(sha, key):
    try:
        with urllib.request.urlopen(urllib.request.Request(VT_API + sha, headers={'x-apikey': key}), timeout=30) as r:
            return verdict(json.load(r)['data']['attributes']['last_analysis_stats'])
    except urllib.error.HTTPError as e:
        return 'unknown' if e.code == 404 else 'failed'
    except (OSError, KeyError, ValueError):
        return 'failed'


def vt():
    """Unknown hashes Santa reported in the last day -> VirusTotal -> santa_vt_malicious. The next run of a flagged
    binary is then blocked like any other known-bad hash. Sends only hashes, never files."""
    key = os.environ.get('VT_API_KEY') or sys.exit('Set VT_API_KEY.')
    st = json.load(open(STATE)) if os.path.exists(STATE) else {'hashes': {}, 'lookups': []}
    now = time.time()
    st['lookups'] = [t for t in st['lookups'] if t > now - 86400]
    st['hashes'] = {h: t for h, t in st['hashes'].items() if t > now}
    aggs = call('POST', '/wazuh-events-v5-security/_search', {'size': 0, 'query': {'bool': {'filter': [
        {'term': {'tags': 'santa-unknown'}}, {'range': {'@timestamp': {'gte': 'now-1d'}}}]}},
        'aggs': {'h': {'terms': {'field': 'process.hash.sha256', 'size': 2000},
                       'aggs': {'pri': {'filter': {'terms': {'tags': ['santa-downloaded', 'santa-staging']}}}}}}})['aggregations']['h']['buckets']
    todo = sorted((b for b in aggs if b['key'] not in st['hashes']), key=lambda b: -b['pri']['doc_count'])
    bad = {}
    for b in todo:
        pri = b['pri']['doc_count'] > 0
        if not within_budget(st['lookups'], time.time(), pri):
            if not pri:
                break   # sorted priority-first: nothing after this can be afforded either
            continue
        v = vt_lookup(b['key'], key)
        st['lookups'].append(time.time())
        st['hashes'][b['key']] = time.time() + RECHECK[v]
        print(time.strftime('%Y-%m-%d %H:%M:%S'), b['key'], v)
        if v == 'malicious':
            bad[b['key']] = time.strftime('VirusTotal %Y-%m-%d')
    if bad:
        kvdb_edit('santa_vt_malicious', lambda c: c.update(bad) or True)
    json.dump(st, open(STATE, 'w'))


# ---- Santa sync server (Moroz) ----
def render_sync(lists, trusted, mode='MONITOR', interval=60):
    """lists: {list name: {entry: note}}, trusted: [(team id, name)] -> Moroz global.toml text. Pure, see selftest."""
    assert mode in ('MONITOR', 'LOCKDOWN')
    out = [f'# Generated by santa5.py sync-config from the Wazuh lists. Do not edit: changes are overwritten.',
           f'client_mode = "{mode}"', 'batch_size = 100', f'full_sync_interval = {interval}',
           'clean_sync = true   # the server is the only source of rules: an entry removed from a list is removed on the Macs', '']
    def rule(kind, policy, ident, msg):
        msg = re.sub(r'[^A-Za-z0-9 :.,()_-]', '', msg)[:120]   # values end up inside a TOML string
        out.extend(['[[rules]]', f'rule_type = "{kind}"', f'policy = "{policy}"', f'identifier = "{ident}"', f'custom_msg = "{msg}"', ''])
    for team, name in trusted:
        if re.fullmatch(VALID['santa_bad_teamids'], team):
            rule('TEAMID', 'ALLOWLIST', team, f'Trusted: {name}')
    for name, kind, why in (('santa_bad_teamids', 'TEAMID', 'blocklisted developer'), ('santa_bad_sha256', 'BINARY', 'known-bad file'),
                            ('santa_vt_malicious', 'BINARY', 'flagged by VirusTotal')):
        for entry in sorted(lists.get(name, {})):
            if re.fullmatch(VALID[name], entry):   # also drops the placeholder entry
                rule(kind, 'BLOCKLIST', entry, f'Blocked by Wazuh: {why}')
    return '\n'.join(out)


def sync_config(outdir, mode='MONITOR', trusted_file=None):
    trusted_file = trusted_file or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'agent', 'trusted-teamids')
    trusted = [tuple(l.split(None, 1) + [''])[:2] for l in open(trusted_file).read().splitlines() if l.strip() and not l.startswith('#')]
    lists = {n: (find('kvdbs', 'document.metadata.title', n, 'custom') or {}).get('content', {}) for n in VALID}
    text = render_sync(lists, trusted, mode)
    path = os.path.join(outdir, 'global.toml')
    if not os.path.exists(path) or open(path).read() != text:
        with open(path + '.tmp', 'w') as f:
            f.write(text)
        os.replace(path + '.tmp', path)   # Moroz re-reads the folder on every request: never let it see half a file
        print(f'{path}: {text.count("[[rules]]")} rules, {mode}')


def logtest(location, event):
    iid = (find('integrations', 'document.metadata.title', 'santa', 'custom') or sys.exit('Santa is not installed: run apply.'))['id']
    m = call('POST', f'{CM}/logtest', {'integration': iid, 'space': 'custom', 'queue': 1, 'location': location, 'event': event, 'trace_level': 'NONE'})['message']
    out = m['normalization'].get('output', {})
    out.get('event', {}).pop('original', None)
    print(json.dumps({'decoders': out.get('wazuh', {}).get('integration', {}).get('decoders', []), 'action': out.get('event', {}).get('action'),
                      'tags': out.get('tags', []), 'rules': sorted(x['rule']['title'] for x in m.get('detection', {}).get('matches', [])), 'event': out}))


def selftest():
    assert [verdict(s) for s in (None, {'malicious': 5}, {'malicious': 1}, {'suspicious': 2}, {})] == ['unknown', 'malicious', 'suspicious', 'suspicious', 'clean']
    now = 1e9
    assert within_budget([now - 1] * 3, now, True) and not within_budget([now - 1] * 3, now, False)
    assert not within_budget([now - 1] * 4, now, True) and within_budget([now - 100] * 4, now, False)
    assert not within_budget([now - 100] * 400, now, False) and within_budget([now - 100] * 400, now, True)
    t = render_sync({'santa_bad_sha256': {'a' * 64: 'x', 'placeholder': 'p', 'junk"; rm': 'x'}, 'santa_bad_teamids': {'BADTEAM123': 'x'}},
                    [('TRUSTED001', 'Good "Co"'), ('nope', 'x')], 'LOCKDOWN')
    assert t.count('[[rules]]') == 3 and 'client_mode = "LOCKDOWN"' in t and 'placeholder' not in t and 'rm' not in t
    assert 'custom_msg = "Trusted: Good Co"' in t and t.index('TRUSTED001') < t.index('BADTEAM123') < t.index('a' * 64)
    import content
    assert len({r['metadata']['title'] for r in content.RULES}) == len(content.RULES) <= 50   # detector limit
    print('selftest ok')


if __name__ == '__main__':
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    cmds = {'apply': apply, 'list': list_cmd, 'vt': vt, 'logtest': logtest, 'selftest': selftest, 'sync-config': sync_config}
    if len(sys.argv) < 2 or sys.argv[1] not in cmds:
        sys.exit(__doc__)
    cmds[sys.argv[1]](*sys.argv[2:])
