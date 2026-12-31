"""Manual release of previously built Pointer images on a local Compose host."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
from urllib.parse import urlsplit

DEPLOY = Path(__file__).resolve().parent


def require(condition, field):
    if not condition:
        raise SystemExit(f"請檢查 {field}")


def check_tls(directory, hostname):
    cert, key = directory / "site.crt", directory / "site.key"
    require(all(p.is_file() and not p.is_symlink() for p in (cert, key)), "TLS 檔案")
    require((key.stat().st_mode & 0o7777) in (0o600, 0o400), "site.key 權限 (600 或 400)")
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key, password=b"")
    # Trust the supplied leaf only for an offline name/time check. The live
    # probe independently checks the real trust chain.
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.hostname_checks_common_name = False
    client.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    client.load_verify_locations(cafile=str(cert))
    to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
    peer = server.wrap_bio(to_server, to_client, server_side=True)
    probe = client.wrap_bio(to_client, to_server, server_hostname=hostname)
    for _ in range(10):
        for endpoint in (probe, peer):
            try:
                endpoint.do_handshake()
            except ssl.SSLWantReadError:
                continue
            if endpoint is probe:
                return
    raise SystemExit("TLS 握手未完成")


INPUTS = ("compose.yaml", "postgres.yaml", "postgres-bootstrap.sh", "split.yaml", "private-ca.yaml", "roles.sh", "backup.sh", "release.py", "verify.py")


def manifest(version, env):
    images = {}
    for service in ("server", "web"):
        tag = f"pointer-{service}:{version}"
        result = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", tag],
                                capture_output=True, env=env)
        identity = result.stdout.strip()
        require(result.returncode == 0 and re.fullmatch(rb"sha256:[0-9a-f]{64}", identity), service)
        images[tag] = identity.decode("ascii")
    migrations = DEPLOY.parent / "db/migrations"
    require(migrations.resolve() == migrations and (migrations / "afterMigrate.sql").is_file()
            and any(migrations.glob("V*__*.sql")), "db/migrations")
    paths = [DEPLOY / name for name in INPUTS]
    files = {}
    for path in paths + sorted(migrations.iterdir()):
        require(path.is_file() and not path.is_symlink(), "部署檔案與遷移目錄")
        files[str(path.relative_to(DEPLOY.parent))] = hashlib.sha256(path.read_bytes()).hexdigest()
    record = {"images": images, "files": files}
    digest = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()
    return dict(record, sha256=digest)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "JSON 重複鍵")
    return obj


def read_json(path, limit=1024*1024):
    try:
        require(path.is_file() and not path.is_symlink(), "JSON 檔案")
        with path.open("rb") as stream:
            raw = stream.read(limit + 1)
        require(len(raw) <= limit, "JSON 大小")
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (OSError, ValueError, RecursionError):
        raise SystemExit("無法讀取 JSON") from None


def compare(reference, actual):
    require(type(reference) is dict and reference.keys() == actual.keys(), "manifest 欄位")
    content = {key: reference[key] for key in ("images", "files")}
    digest = hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()
    require(digest == reference["sha256"], "manifest 摘要")
    for key, items in content.items():
        require(type(items) is dict and items.keys() == actual[key].keys(), key)
        for name, value in items.items():
            label = name if key == "images" or re.fullmatch(
                r"deploy/[a-z.]+|db/migrations/(afterMigrate|V[0-9]+__[a-z0-9_]+)\.sql", name) else key
            require(value == actual[key][name], label)


def validate(env, bundled):
    for field in ("VERSION", "PUBLIC_ORIGIN", "MASTER_KEY", "PGHOST", "PGPORT",
                  "PGDATABASE", "PGSSLMODE", "TLS_DIR", "BACKUP_DIR"):
        require(env.get(field, "").strip(), field)
    try:
        require(len(base64.b64decode(env["MASTER_KEY"], validate=True)) == 32, "MASTER_KEY")
    except ValueError:
        raise SystemExit("請檢查 MASTER_KEY") from None
    oidc = ("OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET")
    if any(env.get(k) for k in oidc):
        require(all(env.get(k) for k in oidc), "OIDC 設定")
    for field in ("PUBLIC_ORIGIN", "OIDC_ISSUER"):
        if not env.get(field):
            continue
        try:
            url = urlsplit(env[field])
            require(url.scheme == "https" and url.hostname and url.username is None
                    and url.port != 0 and not url.query and not url.fragment
                    and (field != "PUBLIC_ORIGIN" or not url.path)
                    and not re.search(r"\s", env[field]), field)
        except ValueError:
            raise SystemExit(f"請檢查 {field}") from None

    for key in ("PGUSER", "PGPASSWORD"):
        values = [env.get(prefix + key, "") for prefix in ("", "APP_", "BACKUP_")]
        require(all(v.strip() for v in values) and len(set(values)) == 3, f"三組獨立 {key}")
        if key == "PGUSER":
            require(all(re.fullmatch(r"[a-z_][a-z0-9_-]{0,62}", v) for v in values), key)
    for field in ("PGPORT", "HTTPS_PORT"):
        port = env.get(field, "8443")
        require(re.fullmatch("[0-9]{1,5}", port) and 1 <= int(port) <= 65535, field)
    require(re.fullmatch(r"[A-Za-z0-9_.-]+", env["PGHOST"]), "PGHOST")
    require(re.fullmatch(r"[A-Za-z0-9_-]+", env["PGDATABASE"]), "PGDATABASE")
    if bundled:
        require((env["PGHOST"], env["PGPORT"], env["PGSSLMODE"]) ==
                ("db", "5432", "disable"), "內建資料庫連線")
    else:
        require(env["PGHOST"] != "db" and env["PGSSLMODE"] == "verify-full",
                "外部資料庫主機與 verify-full")

    if env.get("PG_CA_FILE"):
        ca = Path(env["PG_CA_FILE"])
        require(not bundled and ca.is_absolute() and ca.resolve() == ca and ca.is_file(), "PG_CA_FILE")
        try:
            ssl.create_default_context(cafile=str(ca))
        except (ValueError, OSError):
            raise SystemExit("資料庫 CA 無效") from None
    paths = []
    for field in ["TLS_DIR", "BACKUP_DIR"] + (["PGDATA_DIR"] if bundled else []):
        path = Path(env.get(field, ""))
        require(path.is_absolute() and path.is_dir() and path.resolve() == path, field)
        require(path != Path("/") and all(path != p and path not in p.parents
                                          and p not in path.parents for p in paths), field)
        paths.append(path)
    require(re.fullmatch(r"[1-9][0-9]*", env.get("BACKUP_KEEP_DAYS", "30")), "BACKUP_KEEP_DAYS")
    for clock in env.get("BACKUP_AT", "02:30,14:30").split(","):
        require(re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", clock), "BACKUP_AT")
    try:
        check_tls(paths[0], urlsplit(env["PUBLIC_ORIGIN"]).hostname)
    except (OSError, ValueError):
        raise SystemExit("請檢查 TLS 憑證效期、SAN、私鑰配對與讀取權限") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "manifest", "compare", "apply"])
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--project")
    parser.add_argument("--database", choices=["external", "bundled"])
    parser.add_argument("--split", action="store_true")
    parser.add_argument("--approved-version")
    parser.add_argument("--approved-sha256")
    args = parser.parse_args()
    env = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_")}
    version = env.get("VERSION", "")
    require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", version)
            and version != "latest", "VERSION")
    if args.action in ("manifest", "compare"):
        try:
            if args.action == "compare":
                require(args.manifest, "--manifest")
                compare(read_json(args.manifest), manifest(version, env))
                print("內容相符")
            else:
                print(json.dumps(manifest(version, env), sort_keys=True, indent=2))
        except OSError:
            raise SystemExit("無法讀取發布檔案或執行 Docker") from None
        return
    require(re.fullmatch(r"[a-z0-9][a-z0-9_-]*", args.project or ""), "--project")
    require(args.database, "--database")
    bundled = args.database == "bundled"
    validate(env, bundled)
    command = ["docker", "compose", "--env-file", os.devnull, "-p", args.project,
               "-f", "compose.yaml"]
    if bundled:
        command.extend(["-f", "postgres.yaml"])
    if env.get("PG_CA_FILE"):
        command.extend(["-f", "private-ca.yaml"])
    if args.split:
        command.extend(["-f", "split.yaml"])
    # Compose diagnostics can include interpolated values.
    try:
        result = subprocess.run(command + ["config", "--quiet"], cwd=DEPLOY, env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        require(result.returncode == 0, "Docker Compose 版本、設定與掛載格式")
        print("靜態預檢通過", flush=True)
        if args.action == "check":
            return
        require(args.approved_version == version, "--approved-version")
        require(re.fullmatch("[0-9a-f]{64}", args.approved_sha256 or ""), "--approved-sha256")
        record = manifest(version, env)
        require(args.approved_sha256 == record["sha256"], "核准摘要與本機映像、部署檔案、遷移檔")
        result = subprocess.run(command + ["up", "-d", "--no-build", "--pull", "never",
                                           "--wait", "--wait-timeout", "180"],
                                cwd=DEPLOY, env=env)
        raise SystemExit(result.returncode)
    except OSError:
        raise SystemExit("無法讀取發布檔案或執行 Docker") from None


if __name__ == "__main__":
    main()
