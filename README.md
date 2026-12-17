# santa-wazuh (Wazuh 5)

Connects [Santa](https://northpole.dev) (macOS binary authorization) to Wazuh 5. For Wazuh 4.x use the `main` branch; the two share the Mac side but nothing on the server side.

| Direction | What happens |
|---|---|
| Santa → Wazuh | Santa logs JSON telemetry, the Wazuh agent ships it, the `santa` integration decodes it into standard fields (`process.*`, `user.*`, `event.*`) and 25 rules raise findings. |
| Wazuh → Santa | A known-bad hash or Team ID triggers the `santa-block` active response: Santa block rule added on that Mac, process killed if still running. |
| Threat intel | Four sources decide "known-bad": your hash list, your Team ID list, Wazuh's own threat intelligence feed, VirusTotal lookups of unknown binaries. |
| Health | The agent runs `santactl status --json` hourly; findings if Santa is down or not in Lockdown. |

Tested on Wazuh 5.0.0 (indexer, manager, agent, in Docker) with real Santa 2026.9 events. Not yet run against a Mac with a Wazuh 5 agent; see [Limits](#limits).

## Install

### 1. Each Mac

Needs Santa and an enrolled Wazuh 5 agent; macOS 15+ (for `/usr/bin/jq`).

```sh
sudo ./install-agent.sh
```

The script checks each step, waits while you do the ones macOS reserves for a person (Santa's system extension, Full Disk Access, installing `agent/santa.mobileconfig`), and verifies the result. With an MDM, push those three as payloads instead; see Santa's [deployment docs](https://northpole.dev/deployment/).

### 2. The Wazuh indexer

From any machine that can reach the indexer API (port 9200), with Python 3:

```sh
export SANTA5_INDEXER=https://<indexer>:9200 SANTA5_USER=admin SANTA5_CA=/path/to/root-ca.pem
python3 manager/santa5.py apply
```

It prompts for the password (or set `SANTA5_PASSWORD`). Use `SANTA5_INSECURE=1` instead of `SANTA5_CA` to skip certificate checks. Idempotent: re-run after editing `manager/content.py` or upgrading.

| It creates | Where to see it in the dashboard |
|---|---|
| Integration `santa`: 3 decoders, 3 lists, 25 rules | Ruleset Management |
| Detector `santa` (turns rule matches into findings; Wazuh only makes these for its own integrations) | Threat detectors |
| Active response `santa-block` and its trigger monitor | Explore → Active Responses, Alerting → Monitors |

On an indexer installed minutes ago, `apply` prints a note that the threat feed is not loaded yet; run it again later.

### 3. VirusTotal (optional)

Cron, on the machine from step 2 (the key and password come from the environment):

```
*/5 * * * * VT_API_KEY=... SANTA5_PASSWORD=... SANTA5_INDEXER=... python3 /path/to/manager/santa5.py vt >>/var/log/santa5-vt.log 2>&1
```

### 4. Dashboards (optional)

Dashboards Management → Saved objects → Import, for each file in `dashboards/`:

| File | Shows |
|---|---|
| `santa-overview.ndjson` | What needs attention, threat-intel hits, blocks, unknown binaries (by signer, newest, parent process), macOS security events, remote access, Santa health |
| `santa-telemetry.ndjson` | Every execution: share Lockdown would block (tile and trend), execution mix, which binaries to allow first |

They use Wazuh 5's stock index patterns (`wazuh-findings-v5-security*`, `wazuh-events-v5-security*`); nothing to set up, and no archives are needed. Edit `dashboards/build.py` and run `python3 dashboards/build.py` to regenerate.

### Verify

| Check | Expect |
|---|---|
| Mac: `santactl status` | `Log Type \| json` |
| `python3 manager/santa5.py logtest /var/db/santa/santa.log "$(tail -1 /var/db/santa/santa.log)"` | The decoded event and the rules it hits |
| Block path: `santa5.py list add santa_bad_sha256 <sha256 of a harmless test binary>`, run it | Finding "known-bad hash executed", Santa block rule within a few minutes, next run denied |

## Threat intelligence

All four end in the same response, on the Mac that executed the file.

| Source | How it works | Cost |
|---|---|---|
| Your hash list | `santa5.py list add santa_bad_sha256 <sha256> [note]`. Live in under a minute, no restart. | None |
| Your Team ID list | `santa5.py list add santa_bad_teamids <TeamID> [note]`. Blocks the developer, so rebuilt variants are stopped too. | None |
| Wazuh threat feed | Built into Wazuh 5 (ThreatFox, Cisco Talos, ESET and others; tens of thousands of SHA-256). Matched against every execution's hash. Replaces the MalwareBazaar job of the 4.x version. | None |
| VirusTotal | `santa5.py vt` looks up the hash (never the file) of unknown binaries seen in the last day. ≥ 5 engines: added to `santa_vt_malicious`, so the next run is blocked. | API quota |

`list show <list>` prints a list; `list remove <list> <value>` deletes an entry.

**Team IDs.** Same policy as 4.x:

| What | Where | Effect |
|---|---|---|
| Trust | `agent/trusted-teamids`, applied by `install-agent.sh` | Santa allow rule: binaries stop being "unknown", are never looked up or escalated. |
| Block | `santa_bad_teamids` | Santa Team ID block rule on the Mac that ran it. |
| Escalate | Automatic on a hit from your hash list or the Wazuh feed | The signer's Team ID is blocked as well as the hash, unless Santa has an allow rule for it. |
| Never escalate | VirusTotal verdicts | Hash blocked only: a few engines flagging a legitimate tool would otherwise block everything that developer ships. |

**VirusTotal quota.** Built for the free API (4/minute, 500/day): the script keeps its own count, serves downloaded and staging-path binaries first, holds other unknowns to 3/minute and 400/day, and remembers clean answers for 30 days. Tunables are constants at the top of `manager/santa5.py`.

## Rules

Titles as they appear in findings (`wazuh.rule.title`). Levels are Wazuh 5's: low, medium, high, critical.

| Level | Rules |
|---|---|
| critical → `santa-block` | Known-bad hash (your list) · hash from the Wazuh threat feed · blocklisted Team ID · flagged malicious by VirusTotal |
| high | Blocklisted binary blocked · file access denied by policy · XProtect detected malware · Santa down |
| medium | Execution blocked · unknown binary downloaded / run from a staging folder · removable media blocked · XProtect remediated · Gatekeeper overridden · launch item added · sensitive TCC permission granted · code signature invalidated · SSH login failed · Screen Sharing attached |
| low | Unknown binary allowed (Monitor mode) · disk mounted · watched file accessed · TCC changed · SSH login succeeded · Santa not in Lockdown |

Useful fields for searching `wazuh-events-v5-security` and `wazuh-findings-v5-security`: `event.dataset` (`santa.execution`, `santa.disk`, …), `event.action`, `tags` (`santa-unknown`, `santa-bad-hash`, …), `process.executable`, `process.hash.sha256`, `process.code_signature.team_id`, `process.parent.executable`, `user.name`, `wazuh.agent.name`.

## Operating

- **Undo a block or a trust.** `sudo santactl rule --remove --identifier <sha256>`, or `… --remove --teamid --identifier <TeamID>`. Rules are permanent until removed.
- **Response delay.** Wazuh 5 delivers responses by polling: expect 1 to 3 minutes from execution to block (4.x took seconds). The block stops the next run; the kill only helps for long-running processes.
- **Did the response run?** The Mac's `/Library/Ossec/logs/active-responses.log` is the only record of what ran. The `wazuh-active-responses` index records requests, not outcomes.
- **Sync servers.** If Santa uses a sync server or `StaticRules`, local rule changes are refused and `santa-block` logs a failure.
- **Moving to Lockdown.** Trust your vendors in `agent/trusted-teamids` until `tags:santa-unknown` is quiet, then set `ClientMode` to `2` in the profile.

## Files

| Path | Role |
|---|---|
| `install-agent.sh` | Mac installer |
| `agent/santa.mobileconfig`, `agent/ossec.conf.snippet`, `agent/trusted-teamids` | Santa settings, agent log collection, Team IDs to allow |
| `agent/santa-block.sh` | Active response on the Mac |
| `manager/content.py` | Decoders, lists and rules, as data |
| `manager/santa5.py` | Installer, list management, VirusTotal job, logtest |
| `dashboards/` | Dashboards and their generator |
| `test.sh` | Self-check |

## Tests

```sh
./test.sh
```

Needs Docker with 8 GB of memory, `git`, `jq`, `python3`; takes about 10 minutes. It builds a throwaway Wazuh 5 indexer, manager and agent, installs twice, asserts which rules each of 28 sample events hits, then proves the live path: events written to the agent's Santa log produce findings and the real `santa-block.sh` runs on the agent against a fake `santactl`. The VirusTotal job runs against a fake API. `KEEP=1` leaves the stack up.

## Limits

- **Not yet proven on a Mac.** The test agent is Linux with a fake `santactl`. `install-agent.sh` and the profile are unchanged from 4.x but have not been run with a Wazuh 5 agent on macOS.
- **Dashboards are checked by query, not by eye.** They import cleanly into the Wazuh 5 dashboard and every panel's fields and queries were checked once against test data, but nobody has looked at them rendered and `test.sh` does not cover them.
- **No frequency rules.** "5 blocks in 2 minutes" and "SSH brute force" are not ported; Wazuh 5 rules are per event. Add an Alerting bucket monitor over `wazuh-findings-v5-security` if you need them.
- **One root decoder per space.** `apply` installs `santa-root` as the custom space's root decoder and stops if you already have a different one.
- **`apply` and list changes promote everything** waiting in the draft and test spaces, not only Santa's content.
- **VirusTotal "suspicious" verdicts (1–4 engines) are only logged** by the job; Wazuh 5 has no supported way to inject a derived event.
- **Blocks are per Mac.** Another Mac blocks the same file only after running it once.
