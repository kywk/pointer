"""Offline checks. No Docker Engine or deployment credentials required."""
import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import shutil
import ssl
from threading import Thread
from itertools import product
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

script = Path(__file__).resolve().parents[1] / "release.py"
with TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
    root = Path(tmp).resolve()
    for name in ("tls", "backup", "data"):
        (root / name).mkdir()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", "site.key",
                    "-out", "site.crt"], cwd=root / "tls", check=True, stderr=subprocess.PIPE)
    (root / "tls/site.key").chmod(0o600)
    env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "DOCKER_CONFIG") if k in os.environ}
    env.update(VERSION="ci-1", MASTER_KEY=base64.b64encode(os.urandom(32)).decode(),
               PUBLIC_ORIGIN="https://localhost:8443", TLS_DIR=str(root / "tls"),
               BACKUP_DIR=str(root / "backup"), PGDATA_DIR=str(root / "data"),
               PGUSER="owner", APP_PGUSER="app", BACKUP_PGUSER="backup", PGDATABASE="pointer",
               PGPASSWORD="fixture-owner", APP_PGPASSWORD="fixture-app", BACKUP_PGPASSWORD="fixture-backup",
               PGPORT="5432", DOCKER_HOST=f"unix://{root}/absent.sock", COMPOSE_PROFILES="split")

    def check(database, split=False, invalid=None):
        command = [sys.executable, "-B", str(script), "check", "--project", "pointer-ci",
                   "--database", database]
        if split:
            command.append("--split")
        result = subprocess.run(command, env={**env, **(invalid or {})}, capture_output=True)
        output = result.stdout + result.stderr
        if (result.returncode == 0) != (invalid is None) or b"fixture-" in output or env["MASTER_KEY"].encode() in output:
            raise SystemExit(f"FAIL {database} split={split} {list(invalid or {})}")

    for database, split in product(("external", "bundled"), (False, True)):
        if database == "external":
            env.update(PGHOST="postgres.invalid", PGSSLMODE="verify-full")
            check(database, invalid={"PGSSLMODE": "disable"})
            check(database, invalid={"PG_CA_FILE": str(root / "tls/site.key")})
            env["PG_CA_FILE"] = str(root / "tls/site.crt")
            check(database, split)
            del env["PG_CA_FILE"]
        else:
            env.update(PGHOST="db", PGSSLMODE="disable")
        check(database, split)
    for invalid in ({"MASTER_KEY": "bad"}, {"APP_PGPASSWORD": ""}, {"APP_PGUSER": "owner"},
                    {"PUBLIC_ORIGIN": "http://localhost"}, {"OIDC_CLIENT_ID": "alone"},
                    {"PGDATA_DIR": env["BACKUP_DIR"]}, {"TLS_DIR": str(root / "missing")},
                    {"PUBLIC_ORIGIN": "https://wrong.invalid"}, {"BACKUP_KEEP_DAYS": "0"},
                    {"BACKUP_AT": "25:30"}, {"VERSION": "latest"}, {"PGPORT": "0"}):
        check("bundled", invalid=invalid)
    key = root / "tls/site.key"
    key.chmod(0o644)
    check("bundled", invalid={})
    key.chmod(0o600)

    for missing in ("APP_PGUSER", "APP_PGPASSWORD", "BACKUP_PGUSER", "BACKUP_PGPASSWORD"):
        result = subprocess.run(["docker", "compose", "--env-file", os.devnull, "-f",
                                 str(script.with_name("compose.yaml")), "config", "--quiet"],
                                env={**env, missing: ""}, capture_output=True)
        assert result.returncode and missing.encode() in result.stderr

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(self.server.code)
            self.end_headers()
            data = {"status": self.server.state}
            if self.path == "/api/v1/status":
                data["version"] = "ci-1"
            self.wfile.write(json.dumps(data).encode())

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / "tls/site.crt", key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        Thread(target=server.serve_forever, daemon=True).start()
        for code, state, version, trusted, expected in (
                (200, "ready", "ci-1", True, True), (302, "ready", "ci-1", True, False),
                (200, "pending", "ci-1", True, False), (200, "ready", "old", True, False),
                (200, "ready", "ci-1", False, False)):
            server.code, server.state = code, state
            probe = [sys.executable, "-B", str(script.with_name("verify.py")),
                     "--origin", f"https://localhost:{server.server_port}", "--approved-version", version]
            if trusted:
                probe.extend(["--ca-file", str(root / "tls/site.crt")])
            result = subprocess.run(probe, capture_output=True, env=env)
            if (result.returncode == 0) != expected:
                raise SystemExit(f"Probe failed: {code} {state} {version} {trusted} {result.stderr}")
        server.shutdown()

    stub = root / "docker"
    stub.write_text("""#!/bin/sh
echo "$*" >> "$TMPDIR/calls"
if [ "$1" = image ]; then echo "$IMAGE_ID"; fi
""")
    stub.chmod(0o700)
    env.update(PATH=str(root), TMPDIR=str(root), IMAGE_ID="sha256:" + "a"*64)
    calls = root / "calls"
    check("bundled", True)
    command = [sys.executable, "-B", str(script), "manifest", "--project", "pointer-ci",
               "--database", "bundled", "--split"]
    build_env = {k: env[k] for k in ("PATH", "TMPDIR", "VERSION", "IMAGE_ID")}
    output = subprocess.check_output(command[:4], env=build_env)
    record = json.loads(output)
    assert len(record["images"]) == 2 and "db/migrations/afterMigrate.sql" in record["files"]
    assert "deploy/postgres-bootstrap.sh" in record["files"]
    assert b"fixture-" not in output and env["MASTER_KEY"].encode() not in output
    command[3] = "apply"
    command += ["--approved-version", env["VERSION"], "--approved-sha256", record["sha256"]]
    for invalid in (command[:-2], command[:-1] + ["0"*64], command[:-3] + ["old"] + command[-2:]):
        assert subprocess.run(invalid, env=env, capture_output=True).returncode != 0
    for identity in ("", "sha256:" + "b"*64):
        assert subprocess.run(command, env={**env, "IMAGE_ID": identity}, capture_output=True).returncode != 0
    # Change only a migration in a disposable copy of the approved inputs.
    for name in record["files"]:
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(script.parents[1] / name, target)
    copied = command.copy()
    copied[2] = str(root / "deploy/release.py")
    assert json.loads(subprocess.check_output(copied[:3] + ["manifest"], env=build_env)) == record
    saved = root / "saved.json"
    def compare(data, ok=False, identity=env["IMAGE_ID"]):
        saved.write_bytes(data)
        before = calls.read_text()
        result = subprocess.run(copied[:3] + ["compare", "--manifest", str(saved)],
                                env={**build_env, "IMAGE_ID": identity}, capture_output=True)
        assert (result.returncode == 0) == ok
        assert b"fixture-" not in result.stdout + result.stderr
        assert all(line.startswith("image inspect ") for line in calls.read_text()[len(before):].splitlines())
        assert saved.read_bytes() == data

    compare(output, True)
    compare(output, identity="sha256:" + "b"*64)
    for bad in (b"fixture-", b"[]", b"{" + b'"images":{},' + output[1:],
                json.dumps(dict(record, sha256="0"*64)).encode(),
                json.dumps(dict(record, extra="fixture-")).encode()):
        compare(bad)
    migration = root / "db/migrations/afterMigrate.sql"
    migration.unlink()
    compare(output)
    migration.write_text("-- changed")
    compare(output)
    assert subprocess.run(copied, env=env, capture_output=True).returncode != 0
    assert " up " not in calls.read_text()
    subprocess.run(command, env=env, check=True, capture_output=True)
    prefix = "compose --env-file /dev/null -p pointer-ci -f compose.yaml -f postgres.yaml -f split.yaml "
    assert calls.read_text().splitlines()[-4:] == [
        prefix + "config --quiet", "image inspect --format {{.Id}} pointer-server:ci-1",
        "image inspect --format {{.Id}} pointer-web:ci-1",
        prefix + "up -d --no-build --pull never --wait --wait-timeout 180"]
    (root / "tls/site.key").unlink()
    check("bundled", invalid={})
    print("Release checks OK")
subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("offline.py"))], check=True)
subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("risk.py"))], check=True)
subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("managed.py"))], check=True)
subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("monitor.py"))], check=True)
