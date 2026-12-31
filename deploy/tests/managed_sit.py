"""Opt-in disposable bundled SIT. No real approval or traffic switching."""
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

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import managed as gate
from offline import digest, docker


def execute(*args):
    return subprocess.check_output(args, stderr=subprocess.PIPE)


def write(path, **fields):
    path.write_text(json.dumps(fields))


def trial(work, host, candidate, mode):
    gate.HOST = host
    gate.STATE = work
    name = "pointer-sit-"+secrets.token_hex(5)
    for directory in ("tls", "backup", "db"):
        (work/directory).mkdir()
    execute("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
            "-keyout", work/"tls/site.key", "-out", work/"tls/site.crt")
    shutil.copyfile(work/"tls/site.crt", host/"site-ca.pem")
    with socket.socket() as port:
        port.bind(("127.0.0.1", 0))
        number = str(port.getsockname()[1])
    write(host/"public.json", VERSION=os.environ["VERSION"], PUBLIC_ORIGIN="https://localhost:"+number,
          TLS_DIR=str(work/"tls"), BACKUP_DIR=str(work/"backup"), PGDATA_DIR=str(work/"db"),
          PGHOST="db", PGUSER="owner", APP_PGUSER="app", BACKUP_PGUSER="backup", PGDATABASE="sit",
          PGPORT="5432", PGSSLMODE="disable", HTTPS_PORT=number)
    os.environ.update(MASTER_KEY=base64.b64encode(secrets.token_bytes(32)).decode(),
                      **{k:secrets.token_hex(24) for k in ("PGPASSWORD","APP_PGPASSWORD","BACKUP_PGPASSWORD")})
    now = datetime.now(timezone.utc)
    start = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires = (now+timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    target = dict(format=1, purpose="sit", environment="sit", host="test", project=name,
                  topology="bundled-"+mode, database="sit", config=digest(host/"public.json"), secrets="synthetic")
    write(host/"host.json", **target, minimum=1, clock=start)
    write(host/"evidence.json", format=1, entries=[])
    write(host/"approval.json", **target, id=name, signer="test", candidate=candidate, start=start, expires=expires,
          evidence=digest(host/"evidence.json"), previous="", compatibility="")
    key = work/"test.key"
    execute("openssl", "genpkey", "-algorithm", "Ed25519", "-out", key)
    public = execute("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")[-32:]
    write(host/"trust.json", format=1, version=1, start=start, expires=expires, keys=[
        dict(id="test", purpose="sit", revoked="", public=public.hex(), fingerprint=hashlib.sha256(public).hexdigest())])
    (work/"message").write_bytes(b"Pointer/release/v1\0"+(host/"approval.json").read_bytes())
    execute("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", work/"message", "-out", host/"approval.sig")
    key.unlink()
    write(host/"maintenance.json", approval=digest(host/"approval.json"), closed=True,
          capacity=True, mounts=True, database="empty")
    state = dict(minimum=1, events=[], done={}, pending=None)
    with gate.locked():
        auth = gate.authorize(state)
        _, env, _, _, _ = gate.preflight(auth)
        cmd = ["docker","compose","-p",name,"-f",gate.DEPLOY/"compose.yaml","-f",gate.DEPLOY/"postgres.yaml"]
        if mode == "split":
            cmd.extend(["-f", gate.DEPLOY/"split.yaml"])
        try:
            gate.operate(state, "apply")
            assert state["pending"]["phase"] == "waiting"
            for cid, _ in state["pending"]["containers"].values():
                for mount in json.loads(docker("inspect", "--format", "{{json .Mounts}}", cid)) or []:
                    assert mount["Type"] == "bind" and root in Path(mount["Source"]).resolve().parents
            print("Managed SIT", mode, "waiting")
        finally:
            gate.run(*cmd, "down", "--timeout", "8", env=env, timeout=120)


if __name__ == "__main__":
    os.umask(0o077)
    root = gate.DEPLOY.parents[1]
    assert root.parent == Path.home()/"workspace/tests/pointer" and root.resolve() == root
    assert Path(os.environ["TMPDIR"]).resolve() == root/"tmp"
    endpoint = docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    assert endpoint.startswith("unix:///") and not os.getenv("DOCKER_HOST") and not os.getenv("DOCKER_CONTEXT")
    gate.TOOLS.update(DOCKER_HOST=endpoint, HOME=str(Path.home()), PATH=os.environ["PATH"])
    host = root/"sit"
    for mode in ("all", "split"):
        with tempfile.TemporaryDirectory(dir=root/"docker") as tmp:
            trial(Path(tmp), host, sys.argv[1], mode)
