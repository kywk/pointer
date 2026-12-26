"""Offline checks. No Docker Engine or deployment credentials required."""
import base64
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
                    "-days", "1", "-subj", "/CN=localhost", "-keyout", "site.key",
                    "-out", "site.crt"], cwd=root / "tls", check=True, stderr=subprocess.PIPE)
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
        else:
            env.update(PGHOST="db", PGSSLMODE="disable")
        check(database, split)
    for invalid in ({"MASTER_KEY": "bad"}, {"APP_PGPASSWORD": ""}, {"APP_PGUSER": "owner"},
                    {"PUBLIC_ORIGIN": "http://localhost"}, {"OIDC_CLIENT_ID": "alone"},
                    {"PGDATA_DIR": env["BACKUP_DIR"]}, {"TLS_DIR": str(root / "missing")},
                    {"VERSION": "latest"}, {"PGPORT": "0"}):
        check("bundled", invalid=invalid)
    # Exercise both actions with a recording stub only.
    stub = root / "docker"
    stub.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$TMPDIR/calls"\n')
    stub.chmod(0o700)
    env.update(PATH=str(root), TMPDIR=str(root))
    calls = root / "calls"
    check("bundled", True)
    command = [sys.executable, "-B", str(script), "apply", "--project", "pointer-ci",
               "--database", "bundled", "--split", "--approved-version"]
    if subprocess.run(command + ["wrong"], env=env, capture_output=True).returncode == 0:
        raise SystemExit("Unexpected approval")
    subprocess.run(command + [env["VERSION"]], env=env, check=True, capture_output=True)
    prefix = "compose --env-file /dev/null -p pointer-ci -f compose.yaml -f postgres.yaml -f split.yaml "
    if calls.read_text().splitlines() != [prefix + "config --quiet"] * 3 + [
            prefix + "up -d --no-build --pull never --wait --wait-timeout 180"]:
        raise SystemExit("Unexpected Compose commands")
    (root / "tls/site.key").unlink()
    check("bundled", invalid={})
    print("Release checks OK")
