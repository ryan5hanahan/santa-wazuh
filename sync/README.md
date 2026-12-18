# Sync server (prototype)

Wazuh cannot speak Santa's sync protocol, but [Moroz](https://github.com/groob/moroz), a small open-source sync server, can serve the lists Wazuh holds. `santa5.py sync-config` writes them as Moroz's config.

| With the active response (default) | With the sync server |
|---|---|
| A Mac blocks a file after running it once | Every Mac gets the block at its next sync, before the file runs there |
| Trusted Team IDs installed per Mac by `install-agent.sh` | Served from `agent/trusted-teamids` |
| Monitor/Lockdown set in the profile on each Mac | Set here, for all Macs |
| Blocks land 1 to 3 minutes after the execution | Blocks land within the sync interval (60 s here) of the list change |

**They are alternatives.** With a sync server configured, Santa refuses local rule changes, so `santa-block` can no longer add rules (its log will say so). Detection, findings and the lists work the same either way.

## Run

```sh
docker build -t santa-moroz sync
mkdir -p /srv/santa-sync/configs
python3 manager/santa5.py sync-config /srv/santa-sync/configs            # or: ... /srv/santa-sync/configs LOCKDOWN
docker run -d --name santa-moroz -p 8080:8080 -v /srv/santa-sync:/data santa-moroz \
  -configs /data/configs -tls-cert /data/server.crt -tls-key /data/server.key -persist-events=false
```

Re-run `sync-config` from cron every minute (same environment as `santa5.py vt`). It rewrites the file only when a list changed, and Moroz re-reads it on every request, so nothing needs restarting.

On each Mac, add to the Santa profile: `SyncBaseURL` = `https://<server>:8080/v1/santa/`, and `ServerAuthRootsFile` or `ServerAuthRootsData` if the certificate is from your own CA. Santa requires HTTPS for anything but localhost.

## Limits

- **One manual test with a real Santa.** Santa 2026.10 on an Intel Mac (macOS 15) synced against it over plain HTTP on localhost: it took mode, interval and rules from the server, blocked a served hash, and unblocked it one sync after the entry was removed. `test.sh` only uses a simulated client. HTTPS and Apple Silicon are untested.
- **No client authentication.** Anyone who can reach the port can read your rule list and post events. Put it behind client certificates (`ClientAuthCertificate*` in Santa plus a TLS-terminating proxy) or a private network.
- **Every sync is a clean sync:** rules on the Macs are replaced by the served set, including any added by hand.
- **Clean syncs drop queued events.** Santa uploads a block at once, but events that wait for the next sync (unknown binaries allowed in Monitor mode) are discarded on a clean sync, and here every sync is one. Observed with the real Santa; with `clean_sync = false` they arrived. Santa's `SyncEnableCleanSyncEventUpload` profile key should lift this (read in its source, not tried).
- **Hashes from Wazuh's threat feed are not served** (tens of thousands). A feed hit is still detected when it runs, then nothing blocks it unless you add it to `santa_bad_sha256`.
- **Uploaded events are discarded** (`-persist-events=false`); Wazuh already has them from Santa's log.
- Moroz is built from a pinned commit of a third-party project.
