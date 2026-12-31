"""Inspect the project and probe the Web served by the approved release."""

from datetime import datetime
from html.parser import HTMLParser
import http.client
import json
import os
import re
import ssl
from urllib.parse import urlsplit

import offline
from release import DEPLOY, require

PGDATA = "/var/lib/postgresql/data"
BOOTSTRAP = "/docker-entrypoint-initdb.d/10-pointer.sh"
INSPECT = (
    '{"id":{{json .Id}},"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
    '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
    '"oneoff":{{json (index .Config.Labels "com.docker.compose.oneoff")}},'
    '"image":{{json .Image}},"status":{{json .State.Status}},"exit":{{json .State.ExitCode}},'
    '"started":{{json .State.StartedAt}},"finished":{{json .State.FinishedAt}},'
    '"command":{{json .Config.Cmd}},"mounts":{{json .Mounts}},"tmpfs":{{json (index .HostConfig "Tmpfs")}}}'
)


def compose(host, env):
    command = ["docker", "compose", "--env-file", os.devnull, "-p", host["project"], "-f", DEPLOY/"compose.yaml"]
    if host["topology"].startswith("bundled-"):
        command.extend(["-f", DEPLOY/"postgres.yaml"])
    if env.get("PG_CA_FILE"):
        command.extend(["-f", DEPLOY/"private-ca.yaml"])
    if host["topology"].endswith("-split"):
        command.extend(["-f", DEPLOY/"split.yaml"])
    return command


def expected_services(host, index):
    server, web, postgres, flyway = offline.refs(index["version"])
    database, mode = host["topology"].split("-")
    services = {"web": web, "api": server, "backup": postgres, "migrate": flyway}
    if database == "bundled":
        services.update(db=postgres, roles=postgres)
    if mode == "split":
        services["worker"] = server
    return services


def project_containers(run, host):
    project = host["project"]
    ids = run("docker", "ps", "-aq", "--no-trunc", "--filter", "label=com.docker.compose.project="+project).split()
    require(len(ids) == len(set(ids)) and all(re.fullmatch("[a-f0-9]{64}", cid) for cid in ids), "容器清單")
    if not ids:
        return {}
    items = [json.loads(line) for line in run("docker", "inspect", "--type", "container",
                                            "--format", INSPECT, *ids).splitlines()]
    require(len(items) == len(ids) and {item["id"] for item in items} == set(ids), "容器清單")
    services = {}
    for item in items:
        name = item["service"]
        require(item["project"] == project and item["oneoff"] in ("False", "false")
                and name and name not in services, "容器專案或服務")
        services[name] = item
    return services


def timestamp(value):
    require(type(value) is str and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z", value), "UTC 時間")
    instant = datetime.fromisoformat(value)
    require(instant.year >= 1970, "UTC 時間")
    return instant


def check_mounts(item, bindings, tmpfs=None):
    require(type(item["mounts"]) is list or item["mounts"] is None, "容器掛載")
    require(type(item["tmpfs"]) is dict or item["tmpfs"] is None, "容器暫存掛載")
    temporary = set(item["tmpfs"] or {})
    seen = set()
    for mount in item["mounts"] or []:
        target = mount["Destination"]
        require(target not in seen, "重複容器掛載")
        seen.add(target)
        if mount["Type"] == "tmpfs":
            temporary.add(target)
        else:
            require(target in bindings and mount["Type"] == "bind", "容器掛載目標或類型")
            source, writable = bindings[target]
            require(mount["Source"] == str(source) and mount["RW"] is writable, "容器掛載來源或模式")
    require(seen - temporary == bindings.keys() and temporary == ({tmpfs} if tmpfs else set()), "容器掛載清單")


def check_db_mounts(item, data, *, require_bootstrap=False):
    bindings = {PGDATA: (data, True)}
    # Before upgrade, managed_db may inspect a legacy container without the script.
    if require_bootstrap or any(mount["Destination"] == BOOTSTRAP for mount in item["mounts"] or []):
        bindings[BOOTSTRAP] = (DEPLOY/"postgres-bootstrap.sh", False)
    check_mounts(item, bindings)


def containers(run, host, env, index):
    expected = expected_services(host, index)
    items = project_containers(run, host)
    require(items.keys() == expected.keys(), "部署服務清單")
    bindings = {
        "web": {"/tls": (env["TLS_DIR"], False)},
        "backup": {"/backups": (env["BACKUP_DIR"], True), "/backup.sh": (DEPLOY/"backup.sh", False)},
        "migrate": {"/flyway/sql": (DEPLOY.parent/"db/migrations", False)},
        "roles": {"/roles.sh": (DEPLOY/"roles.sh", False)},
    }
    identities = {}
    for name, item in items.items():
        require(item["image"] == index["images"][expected[name]], "容器映像")
        timestamp(item["started"])
        if name in ("migrate", "roles"):
            require(item["status"] == "exited" and type(item["exit"]) is int and item["exit"] == 0, "遷移或建帳")
        else:
            require(item["status"] == "running", "執行狀態")
        if name == "api":
            require(item["command"] == ["api" if "worker" in expected else "all"], "API 模式")
        if name == "worker":
            require(item["command"] == ["worker"], "Worker 模式")
        if name == "db":
            check_db_mounts(item, env["PGDATA_DIR"], require_bootstrap=True)
        else:
            mounts = bindings.get(name, {})
            if env.get("PG_CA_FILE") and name in ("api", "worker", "migrate", "backup"):
                mounts = mounts | {"/pointer-ca.crt": (env["PG_CA_FILE"], False)}
            check_mounts(item, mounts, PGDATA if name in ("backup", "roles") else None)
        identities[name] = [item["id"], item["image"], item["started"]]
    return identities


class WebEntry(HTMLParser):
    def __init__(self):
        super().__init__()
        self.modules = []

    def handle_starttag(self, tag, attrs):
        require(tag != "base", "Web 附屬資源來源")
        if tag == "script" and ("type", "module") in attrs:
            fields = dict(attrs)
            require(len(fields) == len(attrs), "Web 附屬資源")
            self.modules.append(fields.get("src"))


# StatusPanel compares the API reply with Vite's compiled VITE_VERSION literal.
# A changed bundle format needs a corresponding probe update.
WEB_VERSION = re.compile(
    r"""(?P<reply>[\w$]+)\.status\s*===\s*(?P<ready>['"`])ready(?P=ready)\s*&&\s*"""
    r"""(?P=reply)\.version\s*===\s*(?P<quote>['"`])(?P<version>[A-Za-z0-9_.-]{1,128})(?P=quote)"""
)


def fetch(url, context, path, limit, media):
    connection = http.client.HTTPSConnection(url.hostname, url.port, context=context, timeout=10)
    try:
        connection.request("GET", path, headers={"Cache-Control": "no-cache"})
        response = connection.getresponse()
        require(response.status == 200 and response.getheader("Content-Encoding") in (None, "identity")
                and response.headers.get_content_type() in media, "Web HTTPS 回應")
        body = response.read(limit + 1)
        require(len(body) <= limit, "Web 回應大小")
        return body.decode("utf-8")
    finally:
        connection.close()


def web_version(origin, version, cafile):
    url = urlsplit(origin)
    context = ssl.create_default_context(cafile=cafile)
    context.hostname_checks_common_name = False
    entry = WebEntry()
    entry.feed(fetch(url, context, "/", 256*1024, {"text/html"}))
    entry.close()
    require(len(entry.modules) == 1 and re.fullmatch(
        r"/assets/[A-Za-z0-9_-]+\.js", entry.modules[0] or ""), "Web 入口模組")
    module = fetch(url, context, entry.modules[0], 8*1024*1024, {"application/javascript", "text/javascript"})
    require("/api/v1/status" in module and
            [match["version"] for match in WEB_VERSION.finditer(module)] == [version], "Web 版本")
