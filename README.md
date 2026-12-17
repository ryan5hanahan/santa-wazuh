# santa-wazuh

Connects [Santa](https://northpole.dev) (macOS binary authorization) to Wazuh 4.x.

- **Santa → Wazuh:** Santa writes JSON telemetry; the Wazuh agent ships it; `manager/santa_rules.xml` turns it into alerts (blocked executions, unknown downloaded binaries, USB mounts, file-access policy hits, XProtect, Gatekeeper overrides, launch items, TCC grants, SSH, Screen Sharing).
- **Wazuh → Santa:** when an executed binary's SHA-256 is on the manager's `santa-bad-sha256` list, the agent runs `santa-block.sh`, which adds a Santa block rule and kills the process.
- **Threat intel:** every unknown binary Santa sees has its SHA-256 looked up in VirusTotal by the manager. If enough engines flag it, the same block response fires.
- **Hash feed (optional):** a daily job on the manager pulls macOS malware hashes from MalwareBazaar into a second list. It costs no per-execution API calls and is checked against every execution, not only unknown ones.
- **Health:** the agent runs `santactl status --json` hourly; Wazuh alerts if Santa is down or not in Lockdown.

Tested against Wazuh manager 4.14.11. **Not compatible with Wazuh 5** (see below).

## Setup

### On each Mac

Requires Santa and the Wazuh agent already installed, and macOS 15+ (for `/usr/bin/jq`).

1. **Approve Santa.** In System Settings, allow the Santa system extension and grant it Full Disk Access. Check with `santactl status`.
2. **Install the Santa profile.** Open `agent/santa.mobileconfig`, then install it in System Settings → Device Management. It sets JSON logging, limits telemetry to security-relevant events, and keeps Monitor mode. With an MDM, push the same keys from there instead.
3. **Install the agent side.**

   ```sh
   sudo ./install-agent.sh
   ```

   This appends `agent/ossec.conf.snippet` to `/Library/Ossec/etc/ossec.conf`, installs `santa-block.sh` into `/Library/Ossec/active-response/bin/`, and restarts the agent. Safe to re-run.

### On the Wazuh manager

Copy this repo to the manager and run:

```sh
sudo ./install-manager.sh
```

It installs `manager/santa_rules.xml`, creates the empty hash list `/var/ossec/etc/lists/santa-bad-sha256`, registers that list inside the existing `<ruleset>` block of `ossec.conf` (a second `<ruleset>` block silently breaks list loading), appends the active-response wiring from `manager/ossec.conf.snippet`, validates the config, and restarts the manager. It backs up `ossec.conf` first and restores it if validation fails. Safe to re-run.

The installer prompts once for a VirusTotal API key (or pass `sudo VT_API_KEY=... ./install-manager.sh`). Leave it blank to skip VirusTotal lookups; re-run later to add one. The key is stored in `ossec.conf`.

It also prompts once for an abuse.ch Auth-Key (free, from https://auth.abuse.ch/; or pass `MB_AUTH_KEY=...`) to enable the MalwareBazaar hash feed. Blank skips it.

To block a hash, add a lowercase SHA-256 followed by a colon, one per line, then restart the manager:

```sh
echo '84de9c61777ca36b13228e2446d53e966096e78db7a72c632b5c185b2ffe68a6:' | sudo tee -a /var/ossec/etc/lists/santa-bad-sha256
sudo systemctl restart wazuh-manager
```

### Verify

- On the Mac: `tail -1 /var/db/santa/santa.log` shows a JSON line.
- On the manager: paste that line into `/var/ossec/bin/wazuh-logtest -l /var/db/santa/santa.log`; it should hit a `1006xx` rule.
- Block path: add the SHA-256 of a harmless test binary to the list, restart the manager, run the binary. Expect alert 100614, a line in `/Library/Ossec/logs/active-responses.log`, and the next run blocked by Santa.

## Rules

| ID | Level | Fires on |
|---|---|---|
| 100610 | 2 | Any execution (not alerted by default) |
| 100611 / 100612 | 8 / 12 | Execution blocked / blocked by an explicit blocklist rule |
| 100613 | 10 | 5 blocks in 2 minutes on one host |
| 100614 | 13 | Known-bad hash executed → triggers `santa-block` |
| 100618 | 13 | MalwareBazaar-listed hash executed → triggers `santa-block` |
| 100615 | 3 | Unknown binary allowed in Monitor mode |
| 100616 / 100617 | 7 | …that was downloaded / ran from `/tmp`, Downloads, `/Volumes`, `/Users/Shared` |
| 100620 / 100621 | 4 / 8 | Disk mounted (internal SSD volumes ignored by 100622) / removable media blocked |
| 100630 / 100631 | 5 / 10 | File-access policy audit / deny |
| 100640 / 100641 | 12 / 8 | XProtect detected / remediated malware |
| 100650 | 8 | Gatekeeper overridden by user |
| 100660 | 7 | Launch item added |
| 100670 / 100671 | 4 / 8 | TCC change / sensitive TCC permission granted |
| 100680 | 7 | Code signature invalidated at runtime |
| 100690 / 100691 / 100692 | 3 / 5 / 10 | SSH login success / failure / brute force |
| 100695 | 6 | Screen Sharing session attached |
| 100711 / 100712 | 13 / 8 | VirusTotal: malicious (→ triggers `santa-block`) / suspicious, below block threshold |
| 100701 / 100702 | 10 / 3 | Santa daemon down / not in Lockdown |

## Operating notes

- **Noise:** in Monitor mode on a developer Mac, 100615 can fire a lot. Lower it to level 2 if so.
- **Blocks are permanent.** Undo with `sudo santactl rule --remove --identifier <sha256>`.
- **Sync servers:** if Santa uses a sync server or `StaticRules`, local `santactl rule` changes are refused and the block response will log a failure.
- **VirusTotal lookups:** `manager/custom-santa-vt.py` runs on rules 100615–100617 (unknown binaries). It sends only the hash, never the file. A binary is blocked and killed when `MALICIOUS_THRESHOLD` (default 5) engines flag it; 1–4 raises alert 100712 only. Lookups, deferrals and failures are logged to `/var/ossec/logs/integrations.log`.
- **VirusTotal quota:** the script is built for the free API (4 requests a minute, 500 a day; constants `PER_MINUTE` / `PER_DAY` for a paid key):
  - It keeps its own count and never exceeds the limits. A lookup that doesn't fit is deferred and retried the next time that binary runs.
  - Downloaded or staging-path binaries (100616, 100617) can always use the budget. Other unknown binaries are held to 3 a minute and 400 a day, so the remainder is reserved for the risky ones.
  - A clean verdict is remembered for 30 days; a hash VirusTotal has never seen is re-asked after a day. State lives in `/var/ossec/logs/santa-vt-cache.json`.
- **Cut lookups (and alert noise) for free:** allow the vendors you trust in Santa by Team ID. Their binaries then stop being "unknown" for good, including after updates, so they never raise 100615 or cost a lookup. You need these rules before Lockdown anyway.

  ```sh
  santactl fileinfo /Applications/Docker.app   # shows the Team ID
  sudo santactl rule --allow --teamid --identifier 9BNSXJN65R --comment "Docker"
  ```

  The `team_id` of every unknown binary is also in the 100615 alerts (`data.execution.target.code_signature.team_id`). Homebrew builds are ad-hoc signed and have none.
- **MalwareBazaar feed:** `manager/santa-malwarebazaar.py` runs daily from `/etc/cron.d/santa-malwarebazaar`. It downloads the "recent additions" export (last 48 hours), keeps the Mach-O samples (`SANTA_MB_KEEP`; typically a handful out of a few thousand rows), and adds their SHA-256 to `/var/ossec/etc/lists/santa-malwarebazaar`. The list only grows. The manager is restarted only when the list changed, because Wazuh 4.x reloads lists only on restart. Runs are logged to `/var/ossec/logs/integrations.log`. It starts empty and fills from the day you enable it; coverage is narrower than VirusTotal's, so treat it as a complement. abuse.ch offers the data under fair use and may require a paid plan for commercial use.
- **Wazuh's built-in VirusTotal integration** (file-integrity events) also works: add `87105` to `<rules_id>` in `ossec.conf`; the block script hashes the flagged file and blocks it.
- **Lockdown:** change `ClientMode` to `2` in the profile once the 100615 alerts show what you need to allowlist.

## Dashboards

Two dashboards for the Wazuh dashboard (OpenSearch Dashboards 2.19), in `dashboards/`:

- **`santa-overview.ndjson`: security overview.** Alerts only, so it works on any install: what needs attention, threat-intel hits, blocks, unknown binaries and who signed them, macOS security events, remote access, Santa health.
- **`santa-telemetry.ndjson`: execution telemetry and Lockdown readiness.** Every execution Santa reported, including the share Lockdown would block. Needs the archives indexed: `<logall_json>yes</logall_json>` on the manager, archives enabled in Filebeat, and a `wazuh-archives-*` index pattern.

Import under Dashboards Management → Saved objects → Import. The files reference index patterns with the IDs `wazuh-alerts-*` and `wazuh-archives-*`; if yours have other IDs, the import dialog asks which pattern to use instead. Then open each index pattern and click refresh, so it picks up the Santa fields (`data.execution.*`).

`python3 dashboards/build.py` regenerates both files; edit it rather than the JSON.

## Tests

```sh
./test.sh
```

Needs Docker and `jq`. Loads the rules into a throwaway Wazuh manager, asserts which rule each sample event hits, and runs `santa-block.sh` against a fake `santactl`.

## Wazuh 5

The manager side does not work on Wazuh 5. Checked against the `wazuh/wazuh-manager:5.0.0` image (which reports stage `rc3`): there is no `/var/ossec`, no `etc/rules` directory, no `wazuh-logtest`, and no active-response section in `wazuh-manager.conf`. Rules, the hash list and the response wiring would need porting to the v5 engine. The Mac side has not been tested with a v5 agent.
