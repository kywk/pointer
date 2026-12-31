"""Opt-in managed SIT on a local disposable Docker host using preloaded images."""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import managed as gate
import managed_db as db
import managed_runtime as runtime
from offline import digest, docker

HOST_FILES = (
    "public.json", "host.json", "evidence.json", "approval.json", "trust.json", "approval.sig",
    "maintenance.json", "business.json", "site-ca.pem",
)


def execute(*args):
    return subprocess.check_output(args, stderr=subprocess.PIPE)


def write(path, **fields):
    path.write_text(json.dumps(fields))


def clock():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sign_target(work, host, target, candidate):
    start = clock()
    expires = (datetime.now(timezone.utc)+timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    write(host/"host.json", **target, minimum=1, clock=start)
    write(host/"evidence.json", format=1, entries=[])
    write(host/"approval.json", **target, id=target["project"], signer="test", candidate=candidate, start=start,
          expires=expires, evidence=digest(host/"evidence.json"), previous="", compatibility="")
    key = work/"test.key"
    execute("openssl", "genpkey", "-algorithm", "Ed25519", "-out", key)
    public = execute("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")[-32:]
    write(host/"trust.json", format=1, version=1, start=start, expires=expires, keys=[
        dict(id="test", purpose="sit", revoked="", public=public.hex(), fingerprint=hashlib.sha256(public).hexdigest())])
    message = work/"message"
    message.write_bytes(b"Pointer/release/v1\0"+(host/"approval.json").read_bytes())
    execute("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", message, "-out", host/"approval.sig")
    key.unlink()


def fixture_sql(command, env, sql):
    result = subprocess.run([*command, "exec", "-T", "independent", "psql", "-XqwAt",
                             "-v", "ON_ERROR_STOP=1", "-U", "fixture", "-d", "fixture"],
                            input=sql, text=True, capture_output=True, env=env, timeout=20)
    assert result.returncode == 0, "external fixture SQL failed"
    return result.stdout.strip()


def external_database(command, env, project, work, passwords):
    gate.run(*command, "up", "-d", "--no-build", "--pull", "never", env=env)
    cid = gate.run(*command, "ps", "-q", "independent", env=env)
    mounts = json.loads(gate.run("docker", "inspect", "--format", "{{json .Mounts}}", cid))
    assert {mount["Source"] for mount in mounts if mount["Type"] == "bind"} == {
        str(work/"db"), str(work/"tls"),
    }
    assert len(mounts) == 2
    gate.run("docker", "network", "connect", "--alias", "independent", project+"_default", cid)
    deadline = time.monotonic()+30
    while True:
        try:
            gate.run(*command, "exec", "-T", "independent", "pg_isready", "-h", "127.0.0.1", "-U", "fixture",
                     "-d", "fixture", env=env, timeout=5)
            break
        except SystemExit:
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)
    fixture_sql(command, env, f"""
        CREATE ROLE owner LOGIN PASSWORD '{passwords["PGPASSWORD"]}';
        ALTER DATABASE fixture OWNER TO owner;
        CREATE ROLE app LOGIN PASSWORD '{passwords["APP_PGPASSWORD"]}';
        CREATE ROLE backup LOGIN PASSWORD '{passwords["BACKUP_PGPASSWORD"]}';
    """)
    instance = fixture_sql(command, env, """
        SELECT system_identifier::text || '/' || (SELECT oid FROM pg_database WHERE datname=current_database())::text
        FROM pg_control_system();
    """)
    capacity = gate.run(*command, "exec", "-T", "independent", "df", "-Pk", runtime.PGDATA,
                        runtime.PGDATA+"/pg_wal", env=env)
    available = min(int(line.split()[3])*1024 for line in capacity.splitlines()[1:])
    return dict(instance=instance, availableBytes=available, measuredAt=clock())


def exercise(work, host, candidate, target, public, env, fixture, fixture_env, passwords):
    external = bool(fixture)
    receipt = dict(approval="", closed=True, database="empty", minFreeBytes=dict(backup=1048576, database=1048576))
    if external:
        # Let Compose initialize the network without starting app services, then
        # attach a separately managed TLS-enabled DB to it under the probe DNS name.
        gate.run(*runtime.compose(target, env), "run", "--rm", "--no-deps", "--pull", "never", "-T",
                 "--entrypoint", "/bin/true", "restore", env=env)
        receipt["externalCapacity"] = external_database(fixture, fixture_env, target["project"], work, passwords)
    sign_target(work, host, target, candidate)
    receipt["approval"] = digest(host/"approval.json")
    write(host/"maintenance.json", **receipt)
    state = dict(minimum=1, events=[], done={}, pending=None)
    if target["topology"] == "external-all":
        fixture_sql(fixture, fixture_env, "CREATE SCHEMA occupied AUTHORIZATION owner;")
        with gate.locked():
            try:
                gate.operate(state, "apply")
            except SystemExit as exc:
                assert str(exc) == "請檢查 資料庫非空"
            else:
                raise AssertionError("accepted nonempty external DB")
        assert state["pending"] is None
        fixture_sql(fixture, fixture_env, "DROP SCHEMA occupied;")
    with gate.locked():
        gate.operate(state, "apply")
    pending = state["pending"]
    assert pending["phase"] == "waiting"
    versions = db.migration_versions(gate.read_json(host/"bundle/index.json"))
    assert pending["runtime"]["schema"] == int(versions[-1])
    if external:
        assert pending["runtime"]["instance"] == receipt["externalCapacity"]["instance"]
        write(host/"business.json", operation=pending["operation"], web=public["VERSION"],
              schema=int(versions[-1]), login=True, worker=True, sources=True, backup=True, delivery=True)
        with gate.locked():
            gate.operate(state, "confirm")
        assert state["pending"] is None and state["done"][target["project"]]["phase"] == "confirmed"
    print("Managed SIT", target["topology"], "synthetic confirm" if external else "waiting")


def trial(root, host, candidate, database, mode):
    assert not any((host/name).exists() or (host/name).is_symlink() for name in HOST_FILES), "SIT host must be clean"
    version = os.environ["VERSION"]
    with socket.socket() as port:
        port.bind(("127.0.0.1", 0))
        number = str(port.getsockname()[1])
    work = Path(tempfile.mkdtemp(prefix="managed-", dir=root/"docker"))
    gate.HOST, gate.STATE = host, work
    name = "pointer-sit-"+secrets.token_hex(5)
    public = dict(VERSION=version, PUBLIC_ORIGIN="https://localhost:"+number,
                  TLS_DIR=str(work/"tls"), BACKUP_DIR=str(work/"backup"), PGUSER="owner", APP_PGUSER="app",
                  BACKUP_PGUSER="backup", PGPORT="5432", HTTPS_PORT=number,
                  PG_SHARED_BUFFERS="32MB", PG_CACHE_SIZE="128MB")
    passwords = {key: secrets.token_hex(24) for key in ("PGPASSWORD", "APP_PGPASSWORD", "BACKUP_PGPASSWORD")}
    private = passwords | dict(MASTER_KEY=base64.b64encode(secrets.token_bytes(32)).decode())
    fixture = None
    fixture_env = gate.TOOLS | dict(PGDATA_DIR=str(work/"db"), TLS_DIR=str(work/"tls"), PGPASSWORD=secrets.token_hex(24))
    if database == "external":
        public.update(PGHOST="independent", PGDATABASE="fixture", PGSSLMODE="verify-full", PG_CA_FILE=str(work/"tls/site.crt"))
        fixture = ["docker", "compose", "--env-file", os.devnull, "-p", name+"-pg", "-f", gate.DEPLOY/"tests/external.yaml"]
    else:
        public.update(PGHOST="db", PGDATABASE="sit", PGSSLMODE="disable", PGDATA_DIR=str(work/"db"))
    env = gate.TOOLS | public | private
    target = dict(format=1, purpose="sit", environment="sit", host="test", project=name,
                  topology=f"{database}-{mode}", database="sit", secrets="synthetic")
    command = runtime.compose(target, env)
    started = False
    try:
        for directory in ("tls", "backup", "db"):
            (work/directory).mkdir()
        execute("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,DNS:independent",
                "-keyout", work/"tls/site.key", "-out", work/"tls/site.crt")
        write(host/"public.json", **public)
        shutil.copyfile(work/"tls/site.crt", host/"site-ca.pem")
        target["config"] = digest(host/"public.json")
        started = True
        with patch.dict(os.environ, private):
            exercise(work, host, candidate, target, public, env, fixture, fixture_env, passwords)
    finally:
        if started:
            try:
                if fixture:
                    gate.run(*fixture, "down", "--timeout", "8", env=fixture_env, timeout=60)
            finally:
                gate.run(*command, "down", "--timeout", "8", env=env, timeout=60)
        for file in HOST_FILES:
            (host/file).unlink(missing_ok=True)
        shutil.rmtree(work)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", help="approved index.json SHA-256")
    parser.add_argument("--database", choices=("bundled", "external", "both"), default="bundled")
    args = parser.parse_args()
    os.umask(0o077)
    root = gate.DEPLOY.parents[1]
    assert gate.DEPLOY.parent == root/"src"
    assert root.parent == Path.home()/"workspace/tests/pointer" and root.resolve() == root
    assert Path(os.environ["TMPDIR"]).resolve() == root/"tmp"
    assert (root/"docker").resolve() == root/"docker" and (root/"sit").resolve() == root/"sit"
    assert (root/"sit/bundle/index.json").is_file() and os.access(root/"sit/release-trust", os.X_OK)
    assert not os.getenv("DOCKER_HOST") and not os.getenv("DOCKER_CONTEXT")
    endpoint = docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    assert endpoint.startswith("unix:///")
    gate.TOOLS.update(DOCKER_HOST=endpoint, HOME=str(Path.home()), PATH=os.environ["PATH"], TMPDIR=str(root/"tmp"))
    databases = ("bundled", "external") if args.database == "both" else (args.database,)
    for database in databases:
        for mode in ("all", "split"):
            trial(root, root/"sit", args.candidate, database, mode)
