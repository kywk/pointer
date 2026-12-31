"""Host-installed entry point. Never import from the delivery directory."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

import evidence
import managed_db
import managed_runtime
import offline
import risk
from release import read_json, require, DEPLOY

STATE = Path("/var/lib/pointer-release")
HOST = Path("/etc/pointer-release")
TOOLS = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(STATE),
         "DOCKER_HOST": "unix:///var/run/docker.sock", "COMPOSE_DISABLE_ENV_FILE": "1"}
PRIVATE = {"MASTER_KEY", "PGPASSWORD", "APP_PGPASSWORD", "BACKUP_PGPASSWORD", "OIDC_CLIENT_SECRET", "SOURCE_PROXY"}
PUBLIC = set("""VERSION PUBLIC_ORIGIN TLS_DIR BACKUP_DIR PGDATA_DIR PGUSER APP_PGUSER BACKUP_PGUSER
PGHOST PGPORT PGDATABASE PGSSLMODE HTTPS_PORT BIND_ADDRESS PG_SHARED_BUFFERS PG_CACHE_SIZE BACKUP_AT
BACKUP_KEEP_DAYS SESSION_TTL LOGIN_LIMIT REQUIRE_MFA OIDC_ISSUER OIDC_CLIENT_ID SBOM_MAX_BYTES
BUNDLE_MAX_BYTES SOURCE_INTERNAL_HOSTS SLACK_API_URL PRODUCTION_ENVIRONMENTS AUTO_REMEDIATION PG_CA_FILE""".split())


@contextmanager
def locked():
    with (STATE/"lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("busy") from None
        yield


def persist(state, event, **details):
    state["events"].append(dict(at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                                actor=os.getuid(), event=event, **details))
    with tempfile.NamedTemporaryFile(dir=STATE, delete=False) as f:
        f.write(json.dumps(state).encode())
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, STATE/"state.json")
    fd = os.open(STATE, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def run(*args, env=TOOLS, timeout=30):
    result = subprocess.run(args, capture_output=True, env=env, timeout=timeout)
    require(result.returncode == 0, "主機檢查或執行結果")
    return result.stdout.decode().strip()


def authorize(state):
    result = json.loads(run(HOST/"release-trust", HOST/"approval.json", HOST/"approval.sig",
                            HOST/"trust.json", HOST/"host.json"))
    require(result["version"] >= state["minimum"], "信任版本")
    if result["version"] > state["minimum"]:
        state["minimum"] = result["version"]
        persist(state, "trust", fingerprint=result["fingerprint"])
    return result


def preflight(auth):
    host = read_json(HOST/"host.json")
    config = HOST/"public.json"
    public = read_json(config)
    require(set(public) <= PUBLIC and all(type(v) is str for v in public.values()), "公開設定")
    require(offline.digest(config) == host["config"], "設定摘要")
    require(offline.digest(HOST/"evidence.json") == auth["evidence"], "證據摘要")
    platform = run("docker", "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}")
    require(platform in ("linux/arm64", "linux/amd64"), "平台")
    frozen = read_json(HOST/"evidence.json")
    production = host["purpose"] != "sit"
    evidence.check(frozen, auth["candidate"], platform, production)
    folder = HOST/"bundle"
    index = offline.verify(folder, auth["candidate"], public["VERSION"], platform)
    if production:
        risk.recheck(HOST/"risk", auth["candidate"], index, frozen["risk"])
    env = TOOLS | public | {k:os.environ[k] for k in PRIVATE if k in os.environ}
    run(sys.executable, "-B", DEPLOY/"offline.py", "check", folder, "--platform", platform,
        "--sha256", auth["candidate"], env=TOOLS | {"VERSION": public["VERSION"]}, timeout=180)
    database, mode = host["topology"].split("-")
    require(database in ("bundled", "external") and mode in ("split", "all"), "拓撲")
    command = [sys.executable, "-B", DEPLOY/"release.py"]
    options = ["--project", host["project"], "--database", database]
    if mode == "split":
        options.append("--split")
    run(*command, "check", *options, env=env)
    return host, env, index, command, options


def verify_runtime(host, env, index, versions, expected_containers=None):
    seen = managed_runtime.containers(run, host, env, index)
    if expected_containers is not None:
        require(seen == expected_containers, "容器異動")
    version = index["version"]
    ca = HOST/"site-ca.pem"
    cafile = ca if ca.exists() else None
    probe = [sys.executable, "-B", DEPLOY/"verify.py", "--origin", env["PUBLIC_ORIGIN"], "--approved-version", version]
    if cafile is not None:
        probe.extend(["--ca-file", cafile])
    run(*probe)
    managed_runtime.web_version(env["PUBLIC_ORIGIN"], version, cafile)
    worker = "worker" if host["topology"].endswith("-split") else "api"
    observed = managed_db.runtime_database(run, host, env, versions, version, seen[worker][2])
    require(managed_runtime.containers(run, host, env, index) == seen, "驗證期間容器異動")
    return seen, observed


def resolve(state):
    """Consume a supervisor's protected incident disposition, never rerun apply."""
    pending = state["pending"]
    require(pending, "無未決操作")
    receipt = read_json(HOST/"resolution.json")
    require(set(receipt) == {"operation", "supervisor", "evidence", "decision", "closed"}
            and receipt["operation"] == pending["operation"] and receipt["closed"] is True
            and re.fullmatch("[A-Za-z0-9_-]{1,64}", receipt["supervisor"])
            and re.fullmatch("[0-9a-f]{64}", receipt["evidence"])
            and receipt["decision"] in ("unchanged-compatible", "restored-reconciled", "no-write"),
            "主管處置")
    pending["phase"] = "resolved"
    state["done"][pending["id"]] = pending
    state["pending"] = None
    if receipt["decision"] == "unchanged-compatible":
        state["rollback"] = pending["operation"]
    elif receipt["decision"] == "restored-reconciled":
        state.pop("rollback", None)
        state.pop("last", None)
    persist(state, "resolved", **receipt)


def operate(state, action):
    if action == "resolve":
        return resolve(state)
    auth = authorize(state)
    key, approved = auth["id"], auth["approval"]
    if key in state["done"]:
        require(state["done"][key]["approval"] == approved, "核准衝突")
        print(json.dumps(state["done"][key]))
        require(state["done"][key].get("phase") == "confirmed", "已結案但未開流")
        return
    pending = state["pending"]
    if action == "apply":
        require(not pending, "未決操作")
    else:
        require(pending and pending["approval"] == approved and pending["phase"] == "waiting", "未待開流")
    host, env, index, cmd, opts = preflight(auth)
    if auth["previous"] or state.get("rollback"):
        require(auth["previous"] == state.get("rollback", state.get("last")), "原操作")
    version = index["version"]
    versions = managed_db.migration_versions(index)
    if action == "apply":
        receipt = read_json(HOST/"maintenance.json")
        if state.get("last") or state.get("rollback"):
            require(receipt.get("database") == "stopped-backed-up", "既有發布必須停寫備份")
        instance = managed_db.maintenance(run, host, env, index, versions, approved, receipt)
        require(authorize(state) == auth, "核准異動")
        pending = state["pending"] = dict(id=key, operation=uuid.uuid4().hex, phase="applying",
                                          approval=approved, version=version)
        persist(state, "intent", **pending)
        run(*cmd, "apply", *opts, "--approved-version", version, "--approved-sha256",
            read_json(HOST/"bundle/manifest.json")["sha256"], env=env, timeout=180)
        seen, observed = verify_runtime(host, env, index, versions)
        require(instance is None or instance == observed["instance"], "套用期間資料庫異動")
        pending.update(phase="waiting", containers=seen, runtime=observed)
        persist(state, "waiting", **pending)
        print(pending["operation"])
    else:
        _, observed = verify_runtime(host, env, index, versions, pending["containers"])
        require(observed == pending["runtime"], "資料庫或 Worker 異動")
        receipt = read_json(HOST/"business.json")
        require(all(receipt[k] is True for k in ("login", "worker", "sources", "backup", "delivery"))
                and type(receipt.get("schema")) is int
                and receipt == dict(operation=pending["operation"], web=version, schema=observed["schema"],
                                    login=True, worker=True, sources=True, backup=True, delivery=True), "業務驗收")
        require(authorize(state) == auth, "核准異動")
        pending["phase"] = "confirmed"
        state.pop("rollback", None)
        state["last"] = pending["operation"]
        state["done"][key] = pending
        state["pending"] = None
        persist(state, "confirmed", **pending)
        print("confirmed")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["apply", "confirm", "status", "resolve"])
    action = p.parse_args().action
    os.umask(0o077)
    with locked():
        state = read_json(STATE/"state.json", 64<<20)
        if action == "status":
            print(json.dumps(state["pending"]))
            return
        try:
            operate(state, action)
        except (Exception, SystemExit) as exc:
            persist(state, "unknown" if isinstance(exc, subprocess.TimeoutExpired) else "denied",
                    operation=(state["pending"] or {}).get("operation"))
            raise SystemExit("拒絕或結果未知，核對狀態") from None


if __name__ == "__main__":
    main()
