# Independent deployment monitoring

English | [繁體中文](../../../deploy/monitor.md)

Each environment and service uses its own configuration, inbox directory and local persistent state directory. Synchronize the clocks of all machines. Publish JSON with a restricted identity over a verified channel, and replace the inbox files atomically. The monitor reads the inbox files and writes only to its own state directory. You can copy the [sample configuration](../../../deploy/monitor.example.json).

```sh
python3 -B deploy/monitor.py config.json sample.json state.json
```

Run one round every minute. `sample.json` still holds the summary of the restricted DBA collector, with `scope` added. When `firstSeconds` is `null`, the signal is unknown. If you used to supply disk and retention evidence in the same JSON, switch to the three source files below when you upgrade. Each file must carry the same `scope` and the time of the actual sample, `at` (UTC, less than 60 seconds ago).

| Source | Read-only sampling |
| --- | --- |
| `diskSample` | On the monitored host, run `python3 -B deploy/monitor_samples.py sit/pointer / /srv/postgres`, replacing the example with the actual mount points. The collector reports the lowest `freePercent` of all mount points. If any mount point is unavailable or cannot be read, it reports `null`. |
| TLS | The monitor performs a handshake directly with `origin` to get the remaining days of the site certificate, and separately checks HTTPS readiness and the version. For a private CA, add the certificate path as `ca` in the configuration. If the handshake or trust check fails, TLS is unknown. |
| `vaultCopySample` | The off-site store supplies `object`, `completedAt`, `verifiedAt` and `readable`. `object` uniquely identifies the location, copy and version. `completedAt` is when that version was first completed, and later reads do not update it. `verifiedAt` is when that version was read back and its digest matched. Set `readable: true` only if it was confirmed readable in this round. |
| `vaultLockSample` | Take the `object` and `retainUntil` of the same version from the read-only object retention information of the store. Set `locked: true` only after confirming that the store enforces a retention lock on that version. The lock must cover at least `vaultRetentionDays` (30 days by default) from completion of the copy and still be in effect. |

Times in each sample use `YYYY-MM-DDTHH:MM:SSZ`. If a file is missing, outdated, out of scope, names a different object version or lacks evidence, the signal is unknown. By default, disk space warns below 20% and escalates below 10%. TLS warns with 30 days left and escalates at 7 days. The off-site copy warns 18 hours after completion and escalates at 24 hours.

## Lost contact and fallback

`primary` and `fallback` are absolute paths of managed executables. They read the event JSON from standard input, remove duplicates by `id`, and exit 0 once delivery is confirmed. If the primary channel fails, the fallback takes over. Critical events go straight to the fallback. Events that are still unconfirmed keep their `id` and are retried in the next round.

`heartbeat` is also the absolute path of a managed executable. Only after it has saved its state and processed the pending events does the monitor send the heartbeat JSON to the standard input of that program. Each `scope` and `minute` has a fixed `id`, and `minute` is the whole minute of Unix time. The receiver keeps the latest heartbeat, updates `heartbeat.json` with it unchanged and atomically, and exits 0 once received. A heartbeat means that this round of monitoring finished. Individual probes can still be unknown.

On a separate on-call host, check the heartbeat every minute after the monitoring run. `watchdog.json` needs only the same `scope` and a `fallback` that can deliver independently. After two rounds without a new heartbeat, it sends an unknown `monitor` event. After two rounds in a row with new heartbeats, it reports recovery. Both go through the fallback.

```sh
python3 -B deploy/monitor.py --watchdog watchdog.json heartbeat.json watchdog-state.json
```

For an isolated drill, stop the main monitor for two rounds, then run it for two rounds, and check that the fallback received one loss and one recovery. Separately, cut the primary channel and check that the fallback received the same event. The enforced lock of the production store and the separate on-call platform must be proven in the real environment.


## Restrict database sampling permissions

After the V32 migration, the DBA creates a separate login role that only has connection rights on the given database and USAGE on the public schema. In psql, as the table owner, name the existing role (`-v collector=pointer_collector`) and grant the 27 columns that [sample.sql](../../../deploy/sample.sql) uses. Confirm that the role inherits nothing from other groups. Use it only in the managed collector. The monitor receives only the summary.

```sql
BEGIN;
GRANT SELECT (version, stopped_at, last_run) ON worker_heartbeat TO :"collector";
GRANT SELECT (enabled, last_success, active_since, interval_minutes) ON source TO :"collector";
GRANT SELECT (alert_id, urgency, created_at, handled_at) ON notice TO :"collector";
GRANT SELECT (id, closed_at) ON alert TO :"collector";
GRANT SELECT (alert_id, notification_id) ON notification_alert TO :"collector";
GRANT SELECT (id, kind, urgency) ON notification TO :"collector";
GRANT SELECT (id, notification_id, state, created_at, tries) ON delivery TO :"collector";
GRANT SELECT (delivery_id, number, result, dispatched_at) ON delivery_attempt TO :"collector";
COMMIT;
```
