from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import monitor
from archive import archive
from monitor_samples import disk_free, vault_hours
from offline import digest

SCOPE = "sit/test"
NOW = datetime(2026, 12, 31, 12, tzinfo=timezone.utc)
MINUTE = int(NOW.timestamp() // 60)
APP = dict(heartbeatSeconds=1, missedPeriods=0, firstSeconds=10, oldestSeconds=0, retries=0, unknown=0)
HEALTHY = dict(APP, https=True, copyHours=10, freePercent=50, tlsDays=90)


def utc_text(value):
    return value.isoformat().replace("+00:00", "Z")


class MonitorTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def put(self, name, data):
        path = self.root / name
        path.write_text(json.dumps(data))
        return path

    def export(self, name, **data):
        return self.put(name, {"scope": SCOPE, "at": utc_text(NOW), **data})

    def receiver(self, name):
        path = self.root / name
        path.write_text('''#!/bin/sh
[ ! -e "$0.disabled" ] || exit 1
cat >> "$0.events" && printf '\n' >> "$0.events"
''')
        path.chmod(0o700)
        return path

    def received(self, path):
        log = path.with_suffix(".events")
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def run_at(self, config, sample, state, minute, *flags):
        args = ["monitor.py", str(config), str(sample), str(state), *flags]
        with patch.object(sys, "argv", args), patch("monitor.datetime") as clock:
            clock.now.return_value = NOW + timedelta(minutes=minute)
            monitor.main()

    def test_mount_samples_use_available_blocks_and_require_all_mounts(self):
        mounts = [self.root / "db", self.root / "backup"]
        blocks = [SimpleNamespace(f_blocks=100, f_bavail=n, f_bfree=99) for n in (44, 19)]
        with patch("monitor_samples.os.path.ismount", return_value=True):
            with patch("monitor_samples.os.statvfs", side_effect=blocks):
                self.assertEqual(disk_free(mounts), 19)
            with patch("monitor_samples.os.statvfs", side_effect=[blocks[0], OSError()]):
                self.assertIsNone(disk_free(mounts))
        script = Path(monitor.__file__).with_name("monitor_samples.py")
        result = subprocess.check_output([sys.executable, "-B", str(script), SCOPE, str(self.root)])
        export = json.loads(result)
        self.assertEqual(export["scope"], SCOPE)
        self.assertIsNone(export["freePercent"])

    def test_each_signal_uses_its_own_fresh_source(self):
        app = self.export("app.json", **dict(APP, firstSeconds=None), tlsDays=90, https=True,
                          freePercent=99, copyHours=1, locked=True, readable=True, marker="private")
        disk = self.export("disk.json", freePercent=19)
        config = dict(scope=SCOPE, diskSample=str(disk))
        with patch("monitor.tls_days", return_value=7), patch("monitor.verify", side_effect=SystemExit):
            sample = monitor.collect(config, app, NOW)
            self.assertEqual({k: monitor.levels(sample)[k] for k in ("dispatch", "https", "disk", "tls", "vault")},
                             dict(dispatch="unknown", https="unknown", disk="warning", tls="critical", vault="unknown"))
            self.assertNotIn("marker", sample)
            self.export("disk.json", freePercent=99, at=utc_text(NOW - timedelta(minutes=1)))
            self.assertEqual(monitor.levels(monitor.collect(config, app, NOW))["disk"], "unknown")

    def test_live_tls_remains_known_when_https_is_unready(self):
        key, cert = self.root / "key.pem", self.root / "cert.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", str(key),
                        "-out", str(cert)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        class Unready(BaseHTTPRequestHandler):
            def handle(self):
                try:
                    super().handle()
                except ConnectionResetError:
                    pass

            def do_GET(self):
                self.send_response(503)
                self.end_headers()

            def log_message(self, *_):
                pass

        now = datetime.now(timezone.utc)
        with HTTPServer(("127.0.0.1", 0), Unready) as server:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            Thread(target=server.serve_forever, daemon=True).start()
            try:
                config = dict(scope=SCOPE, origin=f"https://localhost:{server.server_port}", version="fixture", ca=str(cert))
                sample = monitor.collect(config, self.root / "absent.json", now)
                self.assertFalse(sample["https"])
                self.assertEqual(monitor.levels(sample)["tls"], "critical")
                config["origin"] = f"https://127.0.0.1:{server.server_port}"
                self.assertIsNone(monitor.collect(config, self.root / "absent.json", now)["tlsDays"])
            finally:
                server.shutdown()

    def test_vault_requires_verified_copy_and_current_lock_for_same_version(self):
        completed = NOW - timedelta(hours=24)
        copy = dict(object="copy-version-a", completedAt=utc_text(completed), verifiedAt=utc_text(NOW), readable=True)
        lock = dict(object=copy["object"], locked=True, retainUntil=utc_text(completed + timedelta(days=30)))
        copy_path = self.export("copy.json", **copy)
        lock_path = self.export("lock.json", **lock)
        config = dict(scope=SCOPE, vaultCopySample=str(copy_path), vaultLockSample=str(lock_path))
        self.assertEqual(vault_hours(config, NOW), 24)
        self.assertEqual(monitor.levels(dict(copyHours=vault_hours(config, NOW)))["vault"], "critical")

        for name, fields in (
                ("copy.json", dict(copy, readable=False)),
                ("copy.json", dict(copy, verifiedAt=None)),
                ("copy.json", dict(copy, at=utc_text(NOW + timedelta(seconds=1)))),
                ("lock.json", dict(lock, object="copy-version-b")),
                ("lock.json", dict(lock, scope="prod/test")),
                ("lock.json", dict(lock, locked=False)),
                ("lock.json", dict(lock, retainUntil=utc_text(NOW))),
                ("lock.json", dict(lock, retainUntil=utc_text(completed + timedelta(days=29)))),
                ("lock.json", dict(lock, at=utc_text(NOW - timedelta(seconds=60))))):
            with self.subTest(fields=fields):
                self.export(name, **fields)
                self.assertIsNone(vault_hours(config, NOW))
                self.export(name, **(copy if name == "copy.json" else lock))
        lock_path.unlink()
        self.assertEqual(monitor.levels(dict(copyHours=vault_hours(config, NOW)))["vault"], "unknown")

    def test_transitions_debounce_missing_samples_and_recovery(self):
        state = dict(scope=SCOPE, signals={}, queue=[])
        bad = dict(HEALTHY, heartbeatSeconds=300, copyHours=18, firstSeconds=61, tlsDays=30, freePercent=19)
        for minute, sample in enumerate((HEALTHY, bad, bad, bad, dict(bad, copyHours=24), HEALTHY, HEALTHY), 1):
            monitor.advance(state, monitor.levels(sample), minute)
        self.assertEqual([(e["minute"], e["signal"], e["level"]) for e in state["queue"]], [
            (2, "dispatch", "critical"), (2, "vault", "warning"), (2, "disk", "warning"), (2, "tls", "warning"),
            (3, "worker", "critical"), (5, "vault", "critical"),
            *((7, signal, "ok") for signal in ("worker", "dispatch", "vault", "disk", "tls"))])
        monitor.advance(state, monitor.levels(HEALTHY), 10)
        self.assertEqual(len([e for e in state["queue"] if e["minute"] == 9 and e["level"] == "unknown"]), 10)

    def test_null_dispatch_does_not_recover_a_critical_signal(self):
        state = dict(scope=SCOPE, signals={}, queue=[])
        for minute, first in enumerate((61, None, None, 10, 10), 1):
            monitor.advance(state, monitor.levels(dict(HEALTHY, firstSeconds=first)), minute)
        dispatch = [(event["minute"], event["level"]) for event in state["queue"] if event["signal"] == "dispatch"]
        self.assertEqual(dispatch, [(1, "critical"), (3, "unknown"), (5, "ok")])

    def test_pager_retry_preserves_id_and_heartbeat_requires_ack(self):
        fallback = self.receiver("fallback")
        pulse = self.receiver("heartbeat")
        disabled = fallback.with_suffix(".disabled")
        disabled.touch()
        sample, state = self.root / "app.json", self.root / "state.json"
        config = self.put("cfg.json", dict(scope=SCOPE, primary="/usr/bin/false", fallback=str(fallback), heartbeat=str(pulse)))
        with patch("monitor.collect", return_value=dict(HEALTHY, freePercent=19)) as collect:
            with self.assertRaisesRegex(SystemExit, "值班通報未確認"):
                self.run_at(config, sample, state, 0)
            queued = json.loads(state.read_text())["queue"]
            self.assertEqual(len(queued), 1)
            self.assertEqual(queued[0]["signal"], "disk")
            self.assertEqual(self.received(pulse), [])

            disabled.unlink()
            pulse.with_suffix(".disabled").touch()
            with self.assertRaisesRegex(SystemExit, "監測心跳未確認"):
                self.run_at(config, sample, state, 0)
            self.assertEqual(self.received(fallback), queued)
            self.assertEqual(json.loads(state.read_text())["queue"], [])
            pulse.with_suffix(".disabled").unlink()
            self.run_at(config, sample, state, 0)
            collect.assert_called_once()
        self.assertEqual(self.received(fallback), queued)
        self.assertEqual(self.received(pulse), [monitor.heartbeat(SCOPE, MINUTE)])
        self.assertEqual(set(self.received(pulse)[0]), {"scope", "signal", "minute", "id"})

    def test_independent_watchdog_pages_once_after_loss_and_recovery(self):
        fallback = self.receiver("fallback")
        config = self.put("watchdog.json", dict(scope=SCOPE, fallback=str(fallback)))
        state = self.root / "watchdog-state.json"
        for tick, pulse in enumerate((0, 0, 3, 3, 3, 5, 6)):
            sample = self.put("latest.json", monitor.heartbeat(SCOPE, MINUTE + pulse))
            self.run_at(config, sample, state, tick, "--watchdog")
        events = self.received(fallback)
        self.assertEqual([(e["signal"], e["minute"] - MINUTE, e["level"]) for e in events],
                         [("monitor", 2, "unknown"), ("monitor", 6, "ok")])

    def test_archive_rejects_corruption_and_replacement(self):
        source = self.root / "pointer-20261231T000000Z.dump"
        source.write_bytes(b"first copy")
        vault = self.root / "vault"
        vault.mkdir()
        expected = digest(source)
        archive(source, vault, expected)
        source.write_bytes(b"changed")
        for checksum, failure in ((expected, SystemExit), (digest(source), FileExistsError)):
            with self.assertRaises(failure):
                archive(source, vault, checksum)
        self.assertEqual(digest(vault / source.name), expected)


if __name__ == "__main__":
    unittest.main()
