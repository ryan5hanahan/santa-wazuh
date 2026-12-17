#!/var/ossec/framework/python/bin/python3
"""Wazuh integration: look up the SHA-256 of an unknown binary Santa saw in VirusTotal.

Triggered by the "unknown binary" Santa rules. Sends only the hash to VirusTotal (never the
file) and writes a verdict event back into Wazuh, attributed to the originating agent, so
rule 100711 can trigger the santa-block active response on that Mac.

Economical by design: it keeps its own request budget (never exceeds the API limits), spends
it first on downloaded/staged binaries, and remembers clean answers for 30 days.

integratord calls: custom-santa-vt <alert.json> <api_key> <hook_url>
"""
import json
import os
import re
import sys
import time
from socket import AF_UNIX, SOCK_DGRAM, socket

import requests  # bundled with Wazuh's python; brings its own CA bundle (urllib finds none there)

# Engines that must flag the file before we auto-block and kill it. VirusTotal always has a
# few noisy engines; tune this against what you see in the 100712 (suspicious) alerts.
MALICIOUS_THRESHOLD = 5

# VirusTotal request budget. Defaults are the free public API limits; raise for a paid key.
PER_MINUTE, PER_DAY = 4, 500
# Share of that budget open to ordinary unknown binaries. The rest is held back for the
# priority rules below, so a freshly downloaded binary is never stuck behind a `brew upgrade`.
LOW_PER_MINUTE, LOW_PER_DAY = 3, 400
PRIORITY_RULES = {'100616', '100617'}  # unknown binary that was downloaded / ran from staging

# How long an answer is remembered before the hash may be asked about again.
RECHECK = {'clean': 30 * 86400, 'unknown': 86400, 'suspicious': 86400, 'malicious': 86400}
RETRY_FAILED, RETRY_DEFERRED = 600, 60

WAZUH = os.environ.get('WAZUH_PATH', '/var/ossec')
API = os.environ.get('SANTA_VT_API', 'https://www.virustotal.com/api/v3/files/')
CACHE = f'{WAZUH}/logs/santa-vt-cache.json'
LOG = f'{WAZUH}/logs/integrations.log'


def log(msg):
    with open(LOG, 'a') as f:
        f.write(f'{time.strftime("%Y/%m/%d %H:%M:%S")} santa-vt: {msg}\n')


def verdict(stats):
    """VirusTotal last_analysis_stats (or None if VT has never seen the hash) -> verdict."""
    if stats is None:
        return 'unknown'
    if stats.get('malicious', 0) >= MALICIOUS_THRESHOLD:
        return 'malicious'
    if stats.get('malicious', 0) or stats.get('suspicious', 0):
        return 'suspicious'
    return 'clean'


def within_budget(lookups, now, priority):
    """lookups: timestamps of requests already made. May we make one more?"""
    minute = sum(1 for t in lookups if now - t < 60)
    day = sum(1 for t in lookups if now - t < 86400)
    if priority:
        return minute < PER_MINUTE and day < PER_DAY
    return minute < LOW_PER_MINUTE and day < LOW_PER_DAY


def lookup(sha256, api_key):
    r = requests.get(API + sha256, headers={'x-apikey': api_key}, timeout=15)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.json()['data']['attributes'].get('last_analysis_stats', {})


def send(event, agent):
    if agent.get('id', '000') == '000':
        msg = f'1:santa-vt:{json.dumps(event)}'
    else:
        msg = f'1:[{agent["id"]}] ({agent["name"]}) {agent.get("ip", "any")}->santa-vt:{json.dumps(event)}'
    s = socket(AF_UNIX, SOCK_DGRAM)
    s.connect(f'{WAZUH}/queue/sockets/queue')
    s.send(msg.encode())
    s.close()


def main(alert_path, api_key):
    with open(alert_path) as f:
        alert = json.load(f)
    target = alert.get('data', {}).get('execution', {}).get('target', {})
    sha256 = target.get('executable', {}).get('hash', {}).get('hash', '')
    if not re.fullmatch(r'[0-9a-f]{64}', sha256):
        return

    # State: {"hashes": {sha256: time it may be asked about again}, "lookups": [request times]}
    # ponytail: unlocked JSON file; integratord runs integrations one at a time. Move to
    # sqlite if that ever changes or the state grows past a few thousand hashes.
    now = time.time()
    try:
        with open(CACHE) as f:
            state = json.load(f)
        hashes = {h: t for h, t in state['hashes'].items() if t > now}
        lookups = [t for t in state['lookups'] if now - t < 86400]
    except (OSError, ValueError, KeyError, AttributeError):
        hashes, lookups = {}, []
    if sha256 in hashes:
        return

    def save(recheck_in):
        hashes[sha256] = now + recheck_in
        with open(CACHE, 'w') as f:
            json.dump({'hashes': hashes, 'lookups': lookups}, f)

    priority = str(alert.get('rule', {}).get('id')) in PRIORITY_RULES
    if not within_budget(lookups, now, priority):
        log(f'deferred {sha256}: VirusTotal budget used up, will retry when it runs again')
        return save(RETRY_DEFERRED)

    lookups.append(now)  # a failed request still counts against the quota
    try:
        stats = lookup(sha256, api_key)
    except Exception as e:  # network, bad key, VirusTotal-side rate limit
        log(f'lookup failed for {sha256}: {e}')
        return save(RETRY_FAILED)
    save(RECHECK[verdict(stats)])

    v = verdict(stats)
    log(f'{sha256} {v} {stats}')
    send({
        'integration': 'santa-vt',
        'santa_vt': {
            'verdict': v,
            'malicious': (stats or {}).get('malicious', 0),
            'suspicious': (stats or {}).get('suspicious', 0),
            'permalink': f'https://www.virustotal.com/gui/file/{sha256}',
        },
        # Same shape as a Santa event so santa-block.sh finds the hash, path, pid and signer.
        'execution': {'target': {k: target.get(k, {}) for k in ('id', 'executable', 'code_signature')}},
    }, alert.get('agent', {}))


if __name__ == '__main__':
    if sys.argv[1:] == ['--selftest']:
        assert verdict(None) == 'unknown'
        assert verdict({'malicious': 0, 'suspicious': 0}) == 'clean'
        assert verdict({'malicious': 1}) == 'suspicious'
        assert verdict({'malicious': 0, 'suspicious': 2}) == 'suspicious'
        assert verdict({'malicious': MALICIOUS_THRESHOLD}) == 'malicious'
        full_minute = [1000.0] * LOW_PER_MINUTE
        assert within_budget([], 1000, False)
        assert not within_budget(full_minute, 1001, False)   # ordinary lookups stop early...
        assert within_budget(full_minute, 1001, True)        # ...priority may use the reserve
        assert not within_budget([1000.0] * PER_MINUTE, 1001, True)
        assert within_budget([1000.0] * PER_MINUTE, 1061, True)  # minute window slides
        assert not within_budget([t * 200.0 for t in range(LOW_PER_DAY)], 80000, False)
        assert within_budget([t * 200.0 for t in range(LOW_PER_DAY)], 80000, True)
        assert not within_budget([t * 170.0 for t in range(PER_DAY)], 85000, True)
        print('ok')
    else:
        main(sys.argv[1], sys.argv[2])
