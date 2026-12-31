"""Targeted M21 checks using an isolated TMPDIR and Docker/SQL substitutes."""

from datetime import datetime, timedelta, timezone
import hashlib
from itertools import product
import json
import os
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import managed as gate
import managed_db as db
import managed_runtime as runtime

VERSION = "fixture-1"
INDEX = dict(version=VERSION, images=dict(zip(gate.offline.refs(VERSION), ("server", "web", "postgres", "flyway"))),
             files={f"db/migrations/V{n}__fixture.sql": [] for n in (1, 2, 32)})
VERSIONS = ["1", "2", "32"]
STARTED = "2026-12-31T00:00:00.123456789Z"
INSTANCE = "1234/5678"
WORKER_ID = "fb5b3fca-e7d1-432d-9d73-8f4a6af77d30"


def utc(instant):
    return instant.isoformat().replace("+00:00", "Z")


def bind(target, source, rw=False):
    return dict(Type="bind", Destination=target, Source=str(source), RW=rw)


class RuntimeTests(unittest.TestCase):
    def verify_project(self, database, mode, change=None):
        host = dict(project="fixture", topology=f"{database}-{mode}")
        env = dict(TLS_DIR="/fixture/tls", BACKUP_DIR="/fixture/backup", PGDATA_DIR="/fixture/data")
        if database == "external":
            env["PG_CA_FILE"] = "/fixture/ca.crt"

        def item(service, image, command=None, mounts=(), one_shot=False, tmpfs=None):
            return dict(id=f"{len(items):064x}", project="fixture", service=service, oneoff="False",
                        image=image, command=command, mounts=list(mounts), tmpfs=tmpfs, started=STARTED,
                        status="exited" if one_shot else "running", exit=0)

        ca = [bind("/pointer-ca.crt", env["PG_CA_FILE"])] if database == "external" else []
        items = {}
        items["web"] = item("web", "web", mounts=[bind("/tls", env["TLS_DIR"])])
        items["api"] = item("api", "server", ["api" if mode == "split" else "all"], ca)
        items["backup"] = item("backup", "postgres", mounts=[
            bind("/backups", env["BACKUP_DIR"], True), bind("/backup.sh", gate.DEPLOY/"backup.sh"), *ca,
        ], tmpfs={runtime.PGDATA: ""})
        items["migrate"] = item("migrate", "flyway", mounts=[
            bind("/flyway/sql", gate.DEPLOY.parent/"db/migrations"), *ca,
        ], one_shot=True)
        if mode == "split":
            items["worker"] = item("worker", "server", ["worker"], ca)
        if database == "bundled":
            items["roles"] = item("roles", "postgres", mounts=[bind("/roles.sh", gate.DEPLOY/"roles.sh")],
                                  one_shot=True, tmpfs={runtime.PGDATA: ""})
            items["db"] = item("db", "postgres", mounts=[
                bind(runtime.PGDATA, env["PGDATA_DIR"], True),
                bind("/docker-entrypoint-initdb.d/10-pointer.sh", gate.DEPLOY/"postgres-bootstrap.sh"),
            ])
        if change:
            change(items)

        def run(*args):
            if args[1] == "ps":
                self.assertIn("label=com.docker.compose.project=fixture", args)
                return " ".join(row["id"] for row in items.values())
            self.assertIn(runtime.INSPECT, args)
            return "\n".join(json.dumps(row) for row in items.values())

        self.assertEqual(runtime.containers(run, host, env, INDEX).keys(), items.keys())

    def test_four_topologies(self):
        for database, mode in product(("external", "bundled"), ("all", "split")):
            with self.subTest(database=database, mode=mode):
                self.verify_project(database, mode)

    def test_bundled_requires_read_only_bootstrap_after_apply(self):
        for change in (
            lambda rows: rows["db"]["mounts"].pop(),
            lambda rows: rows["db"]["mounts"][1].update(Source="/wrong/bootstrap.sh"),
            lambda rows: rows["db"]["mounts"][1].update(RW=True),
        ):
            with self.subTest(change=change), self.assertRaises(SystemExit):
                self.verify_project("bundled", "all", change)

    def test_unknown_or_wrong_runtime_signals(self):
        for change in (
            lambda rows: rows["web"].update(image="old"),
            lambda rows: rows["web"]["mounts"][0].update(Source="/wrong/tls"),
            lambda rows: rows["backup"]["mounts"][0].update(RW=False),
            lambda rows: rows["backup"].update(tmpfs=None),
            lambda rows: rows["api"].update(mounts=[]),
            lambda rows: rows["migrate"].update(exit=1),
            lambda rows: rows["worker"].update(command=["all"]),
            lambda rows: rows["worker"].update(oneoff="True"),
            lambda rows: rows.pop("worker"),
            lambda rows: rows.update(extra=dict(rows["worker"], id="a"*64, service="old-worker")),
        ):
            with self.assertRaises(SystemExit):
                self.verify_project("external", "split", change)
        with self.assertRaises(SystemExit):
            self.verify_project("bundled", "all", lambda rows: rows.update(
                worker=dict(rows["api"], id="b"*64, service="worker", command=["worker"])))

    def test_web_version_from_served_entry(self):
        entry = '<script type="module" src="/assets/index-1.js"></script>'
        module = 'fetch(`/api/v1/status`);e.status===`ready`&&e.version===`fixture-1`'
        with patch.object(runtime, "fetch", side_effect=[entry, module]) as fetch:
            runtime.web_version("https://localhost:8443", VERSION, None)
            self.assertEqual([call.args[2] for call in fetch.call_args_list], ["/", "/assets/index-1.js"])
        for html, script in (
            (entry, module.replace(VERSION, "old")),
            (entry, f"const label='{VERSION}';"),
            (entry, module + ";" + module.replace(VERSION, "old")),
            (entry.replace("/assets/", "https://elsewhere/assets/"), module),
        ):
            with patch.object(runtime, "fetch", side_effect=[html, script]), self.assertRaises(SystemExit):
                runtime.web_version("https://localhost:8443", VERSION, None)


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(work.cleanup)
        self.backup, self.data = Path(work.name)/"backup", Path(work.name)/"data"
        self.backup.mkdir()
        self.data.mkdir()
        self.env = dict(BACKUP_DIR=str(self.backup), PGDATA_DIR=str(self.data))
        self.at = datetime.now(timezone.utc) - timedelta(seconds=10)
        self.receipt = dict(approval="signed", closed=True, database="empty", minFreeBytes=dict(backup=1, database=1))
        self.sample = dict(instance=INSTANCE, measuredAt=utc(self.at), availableBytes=1000)

    def check(self, database, receipt, containers, sql=None):
        host = dict(project="fixture", topology=f"{database}-all")
        with patch.object(db, "project_containers", return_value=containers), patch.object(
            db, "postgres", return_value=sql,
        ) as postgres:
            result = db.maintenance(None, host, self.env, INDEX, VERSIONS, "signed", receipt)
            if sql is None:
                postgres.assert_not_called()
            return result

    def test_cold_bundled_requires_empty_data_and_real_capacity(self):
        self.assertIsNone(self.check("bundled", self.receipt, {}))
        with patch.object(db, "filesystem", return_value=(1, 1)), self.assertRaises(SystemExit):
            self.check("bundled", self.receipt, {})  # Both thresholds apply on a shared filesystem.
        (self.data/"PG_VERSION").touch()
        with self.assertRaises(SystemExit):
            self.check("bundled", self.receipt, {})

    def test_external_requires_live_empty_db_and_recent_capacity_of_same_instance(self):
        receipt = dict(self.receipt, externalCapacity=self.sample)
        sql = dict(instance=INSTANCE, quiet=True, empty=True)
        self.assertEqual(self.check("external", receipt, {}, sql), INSTANCE)
        for overrides in (dict(empty=False), dict(quiet=False), dict(quiet=None), dict(instance="2/3")):
            with self.assertRaises(SystemExit):
                self.check("external", receipt, {}, dict(sql, **overrides))
        for sample in (dict(self.sample, availableBytes=0),
                       dict(self.sample, measuredAt=utc(self.at - timedelta(minutes=6))), {}):
            with self.assertRaises(SystemExit):
                self.check("external", dict(receipt, externalCapacity=sample), {}, sql)
        with self.assertRaises(SystemExit):
            self.check("external", self.receipt, {}, sql)

    def test_upgrade_requires_last_backup_after_shutdown(self):
        name = "pointer-20261231T000000Z.dump"
        path = self.backup/name
        data = b"PGDMP synthetic dump"
        path.write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        path.with_suffix(".dump.sha256").write_text(f"{sha}  {name}\n")
        receipt = dict(self.receipt, database="stopped-backed-up", stoppedAt=utc(self.at),
                       backup=dict(file=name, sha256=sha))
        row = dict(file=name, digest=sha, state="succeeded", size=len(data),
                   started=self.at.timestamp()+1, finished=self.at.timestamp()+2)
        sql = dict(instance=INSTANCE, now=self.at.timestamp()+3, quiet=True, backup=row, versions=["1"], failed=False)
        stopped = dict(api=dict(status="exited", finished=utc(self.at)), backup=dict(status="exited"))
        legacy = dict(status="running", tmpfs=None, mounts=[bind(runtime.PGDATA, self.data, True)])
        self.assertEqual(self.check("bundled", receipt, dict(stopped, db=legacy), sql), INSTANCE)
        receipt["externalCapacity"] = self.sample
        self.assertEqual(self.check("external", receipt, stopped, sql), INSTANCE)
        for invalid in (dict(stopped, backup=dict(status="running")),
                        dict(stopped, api=dict(status="exited", finished=utc(self.at+timedelta(seconds=1))))):
            with self.assertRaises(SystemExit):
                self.check("external", receipt, invalid, sql)
        for row_override in (dict(started=self.at.timestamp()-1), dict(state="running"), dict(digest="f"*64)):
            with self.assertRaises(SystemExit):
                self.check("external", receipt, stopped, dict(sql, backup=dict(row, **row_override)))
        path.write_bytes(data + b"corrupt")
        with self.assertRaises(SystemExit):
            self.check("external", receipt, stopped, sql)


class DatabaseTests(unittest.TestCase):
    def test_schema_uses_approved_names_and_requires_all_successful_versions(self):
        self.assertEqual(db.migration_versions(INDEX), VERSIONS)
        with self.assertRaises(SystemExit):
            db.migration_versions(dict(files={"db/migrations/V32.sql": []}))
        db.check_schema(dict(versions=VERSIONS, failed=False), VERSIONS)
        for actual, failed in ((["1", "2", "31"], False), (["1", "2", "32", "33"], False),
                               (["1", "32", "32"], False), (VERSIONS, True), (VERSIONS, None)):
            with self.assertRaises(SystemExit):
                db.check_schema(dict(versions=actual, failed=failed), VERSIONS)
        with self.assertRaises(SystemExit):
            db.check_schema(dict(versions=["1", "33"], failed=False), VERSIONS, upgrading=True)

    def test_worker_requires_one_current_same_version_heartbeat_with_progress(self):
        started = runtime.timestamp(STARTED)
        good = dict(id=WORKER_ID, version=VERSION, current=True, runs=2, started=started.timestamp()+1)
        self.assertEqual(db.check_worker(dict(workers=[good]), VERSION, started), WORKER_ID)
        self.assertIsNone(db.check_worker(dict(workers=[]), VERSION, started))
        self.assertIsNone(db.check_worker(dict(workers=[dict(good, runs=1)]), VERSION, started))
        for workers in ([good, good], [dict(good, version="old")], [dict(good, current=False)],
                        [dict(good, started=started.timestamp()-1)], None):
            with self.assertRaises(SystemExit):
                db.check_worker(dict(workers=workers), VERSION, started)

    def test_postgres_uses_read_only_owner_client_and_propagates_failure(self):
        host = dict(project="fixture", topology="external-split")
        env = dict(PG_CA_FILE="/fixture/ca.crt")
        result = dict(owner=True, primary=True, instance=INSTANCE)
        with patch.object(gate, "run", return_value=json.dumps(result)) as run:
            self.assertEqual(db.postgres(run, host, env, db.QUIET, db.EMPTY), result)
            args = run.call_args.args
            self.assertIn(gate.DEPLOY/"private-ca.yaml", args)
            self.assertIn("restore", args)
            self.assertIn("--no-deps", args)
            self.assertIn("default_transaction_read_only=on", " ".join(map(str, args)))
        with patch.object(gate, "run", side_effect=SystemExit), self.assertRaises(SystemExit):
            db.postgres(gate.run, host, env, db.QUIET)


class OperationTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(work.cleanup)
        state_path = patch.object(gate, "STATE", Path(work.name))
        state_path.start()
        self.addCleanup(state_path.stop)
        self.state = dict(pending=None, minimum=1, events=[], done={})
        self.auth = dict(id="fixture", approval="signed", previous="")
        self.receipts = {"manifest.json": dict(sha256="1"*64), "maintenance.json": dict(database="empty")}
        for patcher in (patch.object(gate, "authorize", return_value=self.auth),
                        patch.object(gate, "preflight", return_value=({}, {}, INDEX, [], [])),
                        patch.object(gate, "read_json", side_effect=lambda path: self.receipts[path.name]),
                        patch("builtins.print")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_lock_and_intent_prevent_parallel_apply_and_replay(self):
        with gate.locked(), self.assertRaises(SystemExit):
            with gate.locked():
                self.fail("second lock acquired")
        with patch.object(db, "maintenance", return_value=None), patch.object(
            gate, "run", side_effect=SystemExit,
        ) as apply:
            with self.assertRaises(SystemExit):
                gate.operate(self.state, "apply")
            disk = gate.offline.read_json(gate.STATE/"state.json")
            self.assertEqual(disk["pending"]["phase"], "applying")
            with self.assertRaises(SystemExit):
                gate.operate(disk, "apply")
            apply.assert_called_once()
        decision = dict(operation=disk["pending"]["operation"], supervisor="fixture", closed=True,
                        decision="unchanged-compatible", evidence="a"*64)
        self.receipts["resolution.json"] = dict(decision, closed=False)
        with self.assertRaises(SystemExit):
            gate.operate(disk, "resolve")
        self.receipts["resolution.json"] = decision
        gate.operate(disk, "resolve")
        self.assertIsNone(disk["pending"])
        self.assertEqual(disk["rollback"], decision["operation"])
        with self.assertRaises(SystemExit):
            gate.operate(disk, "apply")

    def test_failed_preflight_does_not_apply_or_persist_intent(self):
        with patch.object(db, "maintenance", side_effect=SystemExit), patch.object(gate, "run") as apply:
            with self.assertRaises(SystemExit):
                gate.operate(self.state, "apply")
            apply.assert_not_called()
            self.assertIsNone(self.state["pending"])

    def test_confirm_requires_runtime_and_human_receipt_of_expected_schema(self):
        observed = dict(instance=INSTANCE, schema=32, worker=WORKER_ID)
        containers = {"api": ["id", "server", STARTED]}
        with patch.object(db, "maintenance", return_value=INSTANCE), patch.object(gate, "run") as apply, patch.object(
            gate, "verify_runtime", return_value=(containers, observed),
        ) as verify:
            gate.operate(self.state, "apply")
            pending = self.state["pending"]
            self.assertEqual(pending["phase"], "waiting")
            receipt = dict(operation=pending["operation"], web=VERSION, schema=31,
                           login=True, worker=True, sources=True, backup=True, delivery=True)
            self.receipts["business.json"] = receipt
            with self.assertRaises(SystemExit):
                gate.operate(self.state, "confirm")
            receipt["schema"] = 32
            verify.return_value = containers, dict(observed, worker="changed")
            with self.assertRaises(SystemExit):
                gate.operate(self.state, "confirm")
            verify.return_value = containers, observed
            gate.operate(self.state, "confirm")
            self.assertEqual(verify.call_args.args[-1], containers)
            self.assertIsNone(self.state["pending"])
            gate.operate(self.state, "apply")
            self.auth["approval"] = "another"
            with self.assertRaises(SystemExit):
                gate.operate(self.state, "apply")
            apply.assert_called_once()


if __name__ == "__main__":
    unittest.main()
