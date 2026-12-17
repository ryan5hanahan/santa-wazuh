#!/var/ossec/framework/python/bin/python3
"""Wazuh integration: look up the SHA-256 of an unknown binary Santa saw in VirusTotal.

Triggered by the "unknown binary" Santa rules. Sends only the hash to VirusTotal (never the
file) and writes a verdict event back into Wazuh, attributed to the originating agent, so
rule 100711 can trigger the santa-block active response on that Mac.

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
CACHE_TTL = 24 * 3600  # re-ask VirusTotal about a hash at most once a day (free tier: 500/day)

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

    # ponytail: unlocked JSON file; integratord runs integrations one at a time. Move to
    # sqlite if that ever changes or the cache grows past a few thousand hashes.
    try:
        with open(CACHE) as f:
            cache = json.load(f)
    except (OSError, ValueError):
        cache = {}
    now = time.time()
    cache = {h: t for h, t in cache.items() if now - t < CACHE_TTL}
    if sha256 in cache:
        return

    try:
        stats = lookup(sha256, api_key)
    except Exception as e:  # rate limit, network, bad key: log, retry this hash in 10 minutes
        log(f'lookup failed for {sha256}: {e}')
        stats, failed = None, True
    else:
        failed = False
    cache[sha256] = now - (CACHE_TTL - 600 if failed else 0)
    with open(CACHE, 'w') as f:
        json.dump(cache, f)
    if failed:
        return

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
        # Same shape as a Santa event so santa-block.sh finds the hash, path and pid.
        'execution': {'target': {'id': target.get('id', {}), 'executable': target.get('executable', {})}},
    }, alert.get('agent', {}))


if __name__ == '__main__':
    if sys.argv[1:] == ['--selftest']:
        assert verdict(None) == 'unknown'
        assert verdict({'malicious': 0, 'suspicious': 0}) == 'clean'
        assert verdict({'malicious': 1}) == 'suspicious'
        assert verdict({'malicious': 0, 'suspicious': 2}) == 'suspicious'
        assert verdict({'malicious': MALICIOUS_THRESHOLD}) == 'malicious'
        print('ok')
    else:
        main(sys.argv[1], sys.argv[2])
