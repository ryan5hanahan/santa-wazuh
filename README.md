# santa-wazuh

Connects [Santa](https://northpole.dev) (macOS binary authorization) to Wazuh 4.x.

| Direction | What happens |
|---|---|
| Santa → Wazuh | Santa logs JSON telemetry, the Wazuh agent ships it, `santa_rules.xml` raises alerts. |
| Wazuh → Santa | A known-bad hash or Team ID triggers the `santa-block` active response: Santa block rule added on every Mac, process killed where it ran. |
| Threat intel | Four sources decide "known-bad": your hash list, your Team ID list, VirusTotal lookups of unknown binaries, a MalwareBazaar hash feed. |
| Health | The agent runs `santactl status --json` hourly; alerts if Santa is down or not in Lockdown. |
| Dashboards | Security overview, execution telemetry with Lockdown readiness, and Santa beside Wazuh's own endpoint checks. Known-bad hits also appear in Wazuh's built-in Malware Detection module. |

Tested on Wazuh 4.14.11 (manager, agent, dashboard) and Santa 2026.9. Wazuh 5 is [not supported](#limits).

## Install

### 1. Each Mac

Needs Santa and an enrolled Wazuh agent already installed; macOS 15+ (for `/usr/bin/jq`).

```sh
sudo ./install-agent.sh
```

The script checks each step, waits while you do the ones macOS reserves for a person, and verifies the result. Re-run it any time.

| Step | Who | Why it can't be scripted |
|---|---|---|
| Allow Santa's system extension and Full Disk Access | You, in System Settings | Apple only lets a person or an MDM grant these. Part of installing Santa, not of this integration. |
| Install `agent/santa.mobileconfig` | You, one click after the script opens it | Santa release builds read settings only from a configuration profile; macOS won't install one silently. |
| Agent config, block script, trusted Team IDs, restart, verification | The script | |

**With an MDM, no clicks:** push three payloads: Santa's settings (the keys in `agent/santa.mobileconfig`), a system-extension allow for team `ZMCG7MLDV9` / `com.northpolesec.santa.daemon`, and a Full Disk Access (PPPC) grant for the same. See Santa's [deployment docs](https://northpole.dev/deployment/).

The profile sets JSON logging, Monitor mode, and limits telemetry to: Execution, Disk, FileAccess, CodesigningInvalidated, GatekeeperOverride, LaunchItem, TCCModification, XProtect, OpenSSH, ScreenSharing.

### 2. The Wazuh manager

Copy this repo to the manager, then:

```sh
sudo ./install-manager.sh
```

Idempotent. It backs up `ossec.conf`, validates before restarting, and restores on failure. It prompts once for two optional keys; blank skips that feature, re-run to add one later.

| Prompt | Enables | Get one |
|---|---|---|
| VirusTotal API key | Lookups of unknown binaries | virustotal.com account (free tier works) |
| abuse.ch Auth-Key | MalwareBazaar hash feed | https://auth.abuse.ch/ (free; confirm your email or the export returns 403) |

Non-interactive: `sudo VT_API_KEY=... MB_AUTH_KEY=... ./install-manager.sh`.

### 3. Dashboards (optional)

Dashboards Management → Saved objects → Import, for each file in `dashboards/`:

| File | Shows | Needs |
|---|---|---|
| `santa-overview.ndjson` | Alerts: what needs attention, threat-intel hits, blocks, unknown binaries (by signer, newest, parent process), macOS security events, remote access, Santa health | Nothing extra |
| `santa-endpoint.ndjson` | All agents: Santa known-bad and risky binaries beside rootcheck, file integrity and vulnerability alerts, by host | Nothing extra; panels stay empty for modules an agent does not run |
| `santa-telemetry.ndjson` | Every execution: share Lockdown would block (tile and trend), execution mix, which binaries to allow first | Archives indexed: `<logall_json>yes</logall_json>`, archives enabled in Filebeat, a `wazuh-archives-*` index pattern |

The files reference index patterns by the IDs `wazuh-alerts-*` and `wazuh-archives-*`; if yours differ, the import dialog asks which to use. Afterwards open each index pattern and click refresh so it learns the Santa fields (`data.execution.*`); panels error until you do.

Edit `dashboards/build.py` and run `python3 dashboards/build.py` to regenerate; don't edit the JSON.

### Verify

| Check | Expect |
|---|---|
| Mac: `santactl status` | `Log Type \| json` |
| Mac: `tail -1 /var/db/santa/santa.log` | One JSON object |
| Manager: paste that line into `/var/ossec/bin/wazuh-logtest -l /var/db/santa/santa.log` | A `1006xx` rule |
| Block path: add a harmless test binary's SHA-256 to the hash list, restart the manager, run the binary | Alert 100614, process killed within seconds, next run denied by Santa |

## Threat intelligence

All four end in the same response. `santa-block` runs only on the Mac that executed the file.

| Source | Rule | How it works | Cost |
|---|---|---|---|
| Your hash list | 100614 | `/var/ossec/etc/lists/santa-bad-sha256`, one `<sha256>:` per line; restart the manager after editing. Checked on every execution. | None |
| Your Team ID list | 100619 | `/var/ossec/etc/lists/santa-bad-teamids`, one `<TeamID>:` per line. Blocks the developer, so rebuilt variants are stopped too. Checked on every execution. | None |
| MalwareBazaar | 100618 | Daily cron (`/etc/cron.d/santa-malwarebazaar`) adds Mach-O hashes from the last-48-hours export to `/var/ossec/etc/lists/santa-malwarebazaar`; restarts the manager only if the list changed. Checked on every execution. | None per execution. Expect a handful of new hashes a day. |
| VirusTotal | 100711 / 100712 | `custom-santa-vt` looks up the hash (never the file) of each unknown binary (rules 100615–100617). ≥ 5 engines: block and kill. 1–4: alert only. | API quota |

**Team IDs.** A Team ID identifies the developer and survives rebuilds and updates; a hash does not.

| What | Where | Effect |
|---|---|---|
| Trust | `agent/trusted-teamids`, applied by `install-agent.sh` on every Mac | Santa allow rule. Binaries stop being "unknown": no 100615 alert, no VirusTotal lookup, never escalated. |
| Block | `santa-bad-teamids` on the manager (rule 100619) | Santa Team ID block rule on the Mac that ran it; process killed. |
| Escalate | Automatic on a hit from your hash list or MalwareBazaar | The signer's Team ID is blocked as well as the hash, unless Santa has an allow rule for it. A hash rule outranks a Team ID rule in Santa, so the bad file is blocked even when its signer is trusted. |
| Advise | VirusTotal verdict on a signed file (rule 100713) | Hash blocked; the alert names the Team ID for you to add to `santa-bad-teamids`. Not automatic: a few engines flagging a legitimate tool would block everything that developer ships. |

The overview dashboard lists unknown binaries by signer and the newest signers seen. Apple platform binaries and unsigned or ad-hoc binaries (Homebrew) have no Team ID and are never escalated.

**VirusTotal quota.** Built for the free API (4/minute, 500/day):

- The script keeps its own count and never exceeds the limits. A lookup that doesn't fit is deferred until that binary runs again.
- Downloaded or staging-path binaries (100616, 100617) can always use the budget; other unknowns are held to 3/minute and 400/day.
- Clean verdicts are remembered 30 days; a hash VirusTotal has never seen is re-asked after a day.

Tunables are constants at the top of `manager/custom-santa-vt.py`: `MALICIOUS_THRESHOLD`, `PER_MINUTE`, `PER_DAY`, `LOW_PER_MINUTE`, `LOW_PER_DAY`, `RECHECK`. MalwareBazaar's row filter is `SANTA_MB_KEEP` in `manager/santa-malwarebazaar.py`.

**Wazuh's built-in VirusTotal integration** (file-integrity events) also works: add `87105` to the `santa-block` `<rules_id>`; the script hashes the flagged file itself.

## Rules

| ID | Level | Fires on |
|---|---|---|
| 100610 | 2 | Any execution (below the default alert threshold) |
| 100611 / 100612 | 8 / 12 | Execution blocked / blocked by an explicit blocklist rule |
| 100613 | 10 | 5 blocks in 2 minutes on one Mac |
| 100614 / 100618 | 13 | Hash on your list / on the MalwareBazaar list → `santa-block` (hash, and signer unless trusted) |
| 100619 | 13 | Signed by a Team ID on your bad list → `santa-block` (Team ID) |
| 100615 | 3 | Unknown binary allowed (Monitor mode) |
| 100616 / 100617 | 7 | …that was downloaded / ran from `/tmp`, Downloads, `/Volumes`, `/Users/Shared` |
| 100620 / 100621 | 4 / 8 | Disk mounted (internal volumes ignored by 100622) / removable media blocked |
| 100630 / 100631 | 5 / 10 | File-access policy audit / deny |
| 100640 / 100641 | 12 / 8 | XProtect detected / remediated malware |
| 100650 | 8 | Gatekeeper overridden by the user |
| 100660 | 7 | Launch item added |
| 100670 / 100671 | 4 / 8 | TCC change / sensitive TCC permission granted |
| 100680 | 7 | Code signature invalidated at runtime |
| 100690 / 100691 / 100692 | 3 / 5 / 10 | SSH login / failure / brute force |
| 100695 | 6 | Screen Sharing session attached |
| 100701 / 100702 | 10 / 3 | Santa down / not in Lockdown |
| 100711 / 100713 | 13 | VirusTotal malicious, unsigned / signed (alert names the Team ID) → `santa-block` (hash only) |
| 100712 | 8 | VirusTotal suspicious (1–4 engines) |

## Operating

- **Cut noise and lookups for free.** Add the vendors you trust to `agent/trusted-teamids` (one `<TeamID> <name>` per line) and re-run `sudo ./install-agent.sh`. You need these rules before Lockdown anyway. Find a Team ID with `santactl fileinfo /Applications/Docker.app`, in the alert (`data.execution.target.code_signature.team_id`), or on the overview dashboard. Removing a line does not remove the rule.
- **Moving to Lockdown.** Drive the "share Lockdown would block" tile toward zero, then set `ClientMode` to `2` in the profile.
- **Undo a block or a trust.** `sudo santactl rule --remove --identifier <sha256>`, or `sudo santactl rule --remove --teamid --identifier <TeamID>`. Rules are permanent until removed.
- **Sync servers.** If Santa uses a sync server or `StaticRules`, local rule changes are refused and `santa-block` logs a failure.
- **Logs.** Mac: `/Library/Ossec/logs/active-responses.log`. Manager: `/var/ossec/logs/integrations.log` (VirusTotal and MalwareBazaar).
- **Secrets.** VirusTotal key: `ossec.conf` on the manager. abuse.ch key: `/var/ossec/etc/santa-malwarebazaar.key` (root only). Neither is logged.
- **MalwareBazaar terms.** Fair use; commercial use may need a paid plan. Don't fetch the recent export more than once every 5 minutes.

## Files

| Path | Role |
|---|---|
| `install-agent.sh`, `install-manager.sh` | Installers |
| `agent/santa.mobileconfig` | Santa settings profile |
| `agent/ossec.conf.snippet` | Agent log collection (Santa log, hourly status) |
| `agent/santa-block.sh` | Active response on the Mac |
| `agent/trusted-teamids` | Team IDs to allow on every Mac |
| `manager/santa_rules.xml` | Rules |
| `manager/ossec.conf.snippet` | Active-response wiring |
| `manager/custom-santa-vt.py` | VirusTotal integration |
| `manager/santa-malwarebazaar.py` | MalwareBazaar feed job |
| `dashboards/` | Dashboards and their generator |
| `test.sh` | Self-check |

## Tests

```sh
./test.sh
```

Needs Docker and `jq`. Runs `install-manager.sh` twice in a throwaway Wazuh manager, asserts which rule each sample event hits, exercises the VirusTotal integration (verdicts, caching, budget) and the MalwareBazaar job against fakes, and runs `santa-block.sh` against a fake `santactl`. Use `IMG=wazuh/wazuh-manager:<tag> ./test.sh` for another version. It does not cover `install-agent.sh` or the dashboards.

## Limits

- **Wazuh 5:** the manager side does not work. The `wazuh/wazuh-manager:5.0.0` image (stage `rc3`) has no `/var/ossec`, no XML rules directory, no `wazuh-logtest`, and no active-response section in its config. The Mac side is untested with a v5 agent.
- **Fleet blocking is best effort.** The response goes to every connected agent, so one Mac running a known-bad file protects the others (measured: about 2.5 s on both the Mac that ran it and a second Mac). A Mac that is offline at that moment misses the block and gets it only after running the file itself. A Team ID escalation spreads the same way. Blocking ahead of time for every Mac, online or not, needs a Santa sync server.
- **Hash intel is narrow.** A rebuilt binary has a new hash. Team ID rules and Lockdown mode are the durable controls.
- **Volume.** Every execution is shipped to the manager; with archives indexed, expect on the order of hundreds of thousands of events per Mac per day.
