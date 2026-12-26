"""Manual release of previously built Pointer images on a local Compose host."""
import argparse
import base64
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


def validate(env, bundled):
    for field in ("VERSION", "PUBLIC_ORIGIN", "MASTER_KEY", "PGHOST", "PGPORT",
                  "PGDATABASE", "PGSSLMODE", "TLS_DIR", "BACKUP_DIR"):
        require(env.get(field, "").strip(), field)
    require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", env["VERSION"])
            and env["VERSION"] != "latest", "VERSION")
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

    paths = []
    for field in ["TLS_DIR", "BACKUP_DIR"] + (["PGDATA_DIR"] if bundled else []):
        path = Path(env.get(field, ""))
        require(path.is_absolute() and path.is_dir() and path.resolve() == path, field)
        require(path != Path("/") and all(path != p and path not in p.parents
                                          and p not in path.parents for p in paths), field)
        paths.append(path)
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(paths[0] / "site.crt", paths[0] / "site.key", password=b"")
    except (OSError, ValueError):
        raise SystemExit("請檢查 site.crt 與未加密的 site.key 是否成對且可讀") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "apply"])
    parser.add_argument("--project", required=True)
    parser.add_argument("--database", required=True, choices=["external", "bundled"])
    parser.add_argument("--split", action="store_true")
    parser.add_argument("--approved-version")
    args = parser.parse_args()
    require(re.fullmatch(r"[a-z0-9][a-z0-9_-]*", args.project), "--project")
    env = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_")}
    bundled = args.database == "bundled"
    validate(env, bundled)
    command = ["docker", "compose", "--env-file", os.devnull, "-p", args.project,
               "-f", "compose.yaml"]
    if bundled:
        command.extend(["-f", "postgres.yaml"])
    if args.split:
        command.extend(["-f", "split.yaml"])
    # Compose diagnostics can include interpolated values.
    try:
        result = subprocess.run(command + ["config", "--quiet"], cwd=DEPLOY, env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        require(result.returncode == 0, "Docker Compose 版本、設定與掛載格式")
        print("靜態預檢通過", flush=True)
        if args.action == "apply":
            require(args.approved_version == env["VERSION"], "--approved-version")
            result = subprocess.run(command + ["up", "-d", "--no-build", "--pull", "never",
                                                "--wait", "--wait-timeout", "180"],
                                    cwd=DEPLOY, env=env)
            raise SystemExit(result.returncode)
    except OSError:
        raise SystemExit("無法執行 Docker Compose") from None


if __name__ == "__main__":
    main()
