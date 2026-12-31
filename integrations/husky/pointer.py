"""Pointer CI client. Run with Python 3.11+ in isolated mode (-I)."""
import argparse
import hashlib
import io
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from email.parser import BytesHeaderParser
from email.utils import parsedate_to_datetime
from http.client import HTTPSConnection, HTTPException
from pathlib import Path
from urllib.parse import urlsplit

BOM = "bom.cdx.json"
CDXGEN = "11.11.0"
LIMIT = 64 << 20


class Failure(Exception):
    pass


def check(ok, reason="invalid_config"):
    if not ok:
        raise Failure(reason)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(items):
    obj = dict(items)
    check(len(obj) == len(items), "duplicate_field")
    return obj


def decode(data):
    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    check(isinstance(value, dict), "invalid_json")
    return value


def under(root, name):
    path = Path(name)
    check(path.parts and not path.is_absolute() and ".." not in path.parts, "unsafe_path")
    for part in path.parts:
        root = root / part
        check(not root.is_symlink(), "unsafe_path")
    return root


def read(path):
    check(path.is_file() and path.stat().st_size <= LIMIT, "invalid_attachment")
    return path.read_bytes()


def valid_id(value):
    return type(value) is int and 0 < value < 2**63


def endpoint(url):
    parts = urlsplit(url)
    check(parts.scheme == "https" and parts.hostname and parts.username is None
          and not re.search(r"[\s?#\\]", url) and parts.port != 0)
    return parts


def validate_artifact(item, required=True):
    image = item.get("imageDigest")
    if "imageDigest" in item:
        check(re.fullmatch(r"sha256:[a-f0-9]{64}", image), "invalid_artifact")
    if "artifactType" not in item and "artifactDigest" not in item:
        check(image or not required, "missing_artifact")
        return
    kind, value = item["artifactType"], item["artifactDigest"]
    check(kind in ("image", "jar", "war", "archive", "package", "binary")
          and re.fullmatch(r"sha256:[a-f0-9]{64}", value)
          and (not image or (kind == "image" and image == value)), "invalid_artifact")


def validate_config(cfg, cd=False):
    check(cfg["schemaVersion"] == 1 and valid_id(cfg["serviceId"]))
    check(endpoint(cfg["api"]).path.rstrip("/") == "/api/v1")
    check(re.fullmatch(r"[A-Z_][A-Z0-9_]*", cfg["cdTokenEnv" if cd else "tokenEnv"]))
    if cd:
        check(cfg["environment"] and cfg["cdTokenEnv"] != cfg.get("tokenEnv"))
        return
    build = cfg["build"]
    required = {"buildId", "version", "repoUrl", "commitSha", "branch", "sourceProvider"}
    check(required <= build.keys() <= required | {"imageDigest", "artifactType", "artifactDigest"})
    for key, value in build.items():
        check(value and value == value.strip() and value.isprintable()
              and len(value.encode()) <= {"branch": 255, "repoUrl": 500}.get(key, 160))
    check(endpoint(build["repoUrl"]).path.strip("/"))
    check(build["sourceProvider"] in ("github", "gitlab", "gitea", "bitbucket", "azure_devops", "other"))
    check(re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", build["commitSha"]))
    validate_artifact(build, required=False)
    check(isinstance(cfg["expected"], list) and cfg["expected"])


COMPONENT_TYPES = {
    "application", "framework", "library", "container", "platform", "operating-system",
    "device", "device-driver", "firmware", "file", "machine-learning-model", "data",
    "cryptographic-asset",
}
ALIASES = {
    "buildId": ("ci:buildId",), "version": ("buildVersion",),
    "repoUrl": ("cdx:git:remote", "git:remote", "vcs:url"),
    "commitSha": ("cdx:git:commit", "git:commit", "vcs:commit"),
    "branch": ("cdx:git:branch", "git:branch", "vcs:branch"),
    "sourceProvider": (), "imageDigest": (), "artifactType": (), "artifactDigest": (),
}


def validate_bom(data, cfg):
    doc = decode(data)
    check(doc.get("bomFormat") == "CycloneDX" and doc.get("specVersion") in ("1.6", "1.7")
          and valid_id(doc.get("version", 1)), "invalid_bom")
    build = cfg["build"]
    meta = doc.get("metadata", {})
    root = meta.get("component", {})
    check(root.get("version", build["version"]) == build["version"], "source_mismatch")
    for ref in root.get("externalReferences", []):
        if ref["type"] == "vcs":
            check(ref["url"] == build["repoUrl"], "source_mismatch")
    for prop in meta.get("properties", []):
        for field, aliases in ALIASES.items():
            if prop["name"] in (field, "pointer:" + field, *aliases):
                check(prop["value"] == build.get(field), "source_mismatch")
    components = doc.get("components")
    check(isinstance(components, list) and components, "incomplete_bom")
    for entry in doc.get("compositions", []):
        check(entry.get("aggregate") == "complete", "incomplete_bom")
    found = set()
    refs = set()
    pending = [root, *components] if root else components.copy()
    while pending:
        item = pending.pop()
        pending.extend(item.get("components", []))
        check(isinstance(item.get("name"), str) and item["name"].strip()
              and item.get("type") in COMPONENT_TYPES, "invalid_bom")
        if "bom-ref" in item:
            ref = item["bom-ref"]
            check(ref and ref not in refs, "invalid_bom")
            refs.add(ref)
        if item is not root:
            purl = item.get("purl", "").split("?")[0].split("#")[0]
            check(purl.startswith("pkg:") and item.get("version")
                  and purl.endswith("@" + item["version"]), "incomplete_bom")
            found.add(purl)
    for dep in doc.get("dependencies", []):
        check(dep["ref"] in refs and refs.issuperset(dep.get("dependsOn", [])), "invalid_bom")
    check(found.issuperset(cfg["expected"]), "incomplete_bom")
    return doc["specVersion"]


def reconcile_boot(project, data):
    # Offline cdxgen guesses the framework group from filenames. Boot's Gradle
    # libraries lack pom.properties, so require the packaged Maven parent too.
    doc = decode(data)
    candidates = [item for item in doc.get("components", [])
                  if item.get("group") == "org.springframework"
                  and item.get("name") in ("spring-boot", "spring-boot-autoconfigure",
                                          "spring-boot-jarmode-tools")]
    if not candidates:
        return data

    def member(archive, path):
        check(archive.namelist().count(path) == 1 and archive.getinfo(path).file_size <= LIMIT,
              "incomplete_bom")
        return archive.read(path)

    try:
        with zipfile.ZipFile(project) as jar:
            poms = [p for p in jar.namelist() if re.fullmatch(r"META-INF/maven/[^/]+/[^/]+/pom.xml", p)]
            check(len(poms) == 1, "incomplete_bom")
            parent = ET.fromstring(member(jar, poms[0])).find("{*}parent")
            check(parent is not None and parent.findtext("{*}artifactId") == "spring-boot-starter-parent",
                  "incomplete_bom")
            group = parent.findtext("{*}groupId")
            version = parent.findtext("{*}version")
            check(group == "org.springframework.boot" and version, "incomplete_bom")
            for item in candidates:
                name = item["name"]
                path = f"BOOT-INF/lib/{name}-{version}.jar"
                check(item["version"] == version and any(
                    prop["name"] == "SrcFile" and prop["value"].endswith("/" + path)
                    for prop in item.get("properties", [])), "incomplete_bom")
                with zipfile.ZipFile(io.BytesIO(member(jar, path))) as lib:
                    headers = BytesHeaderParser().parsebytes(member(lib, "META-INF/MANIFEST.MF"))
                    namespace = group.replace(".", "/") + "/"
                    check(any(p.startswith(namespace) and p.endswith(".class") for p in lib.namelist())
                          and not any(p.endswith("/pom.properties") for p in lib.namelist())
                          and headers.get_all("Automatic-Module-Name") == [name.replace("-", ".")]
                          and headers.get_all("Implementation-Version") == [version], "incomplete_bom")
                base, sep, qualifiers = item["purl"].partition("?")
                check(base == f"pkg:maven/{item['group']}/{name}@{version}", "incomplete_bom")
                # bom-ref is an opaque graph identifier, independent of the PURL.
                item.update(group=group, purl=f"pkg:maven/{group}/{name}@{version}" + sep + qualifiers)
    except (zipfile.BadZipFile, ET.ParseError, RuntimeError, EOFError):
        raise Failure("incomplete_bom") from None
    return encode(doc)


def generate(source, out, cfg):
    check(cfg["tokenEnv"] not in os.environ, "credential_present")
    check(not any(path.is_symlink() for path in source.rglob("*")), "unsafe_path")
    stack = cfg.get("stack", "spring")
    check(stack in ("spring", "vue", "node", "go"))
    kind, project, options = "js", ".", []
    if stack == "spring":
        kind = "jar"
        project = str(under(source, cfg["jar"]).absolute())
        check(Path(project).is_file() and project.endswith(".jar"), "missing_jar")
        options = ["--project-version", cfg["build"]["version"]]
    elif stack == "go":
        kind = "go"
        check(all((source / name).is_file() for name in ("go.mod", "go.sum")), "missing_modules")
    else:
        check((source / "package-lock.json").is_file(), "missing_lock")
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        env = {"PATH": os.environ["PATH"], "HOME": tmp, "TMPDIR": tmp,
               "CDXGEN_SECURE_MODE": "true", "FETCH_LICENSE": "false",
               "JAVA_TOOL_OPTIONS": f"-Djava.io.tmpdir={tmp} -XX:-UsePerfData"}
        if stack == "go":
            env.update(GOPROXY="off", GOTOOLCHAIN="local", GOTELEMETRY="off",
                       GOMODCACHE=os.environ.get("GOMODCACHE", tmp + "/modules"))

        def invoke(*args):
            return subprocess.run(["cdxgen", *args], cwd=source, env=env, timeout=120,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, check=True).stdout.strip()
        try:
            banner = re.sub(rb"\x1b\[[0-9;]*m", b"", invoke("--version"))
            check(banner.split(b"\n", 1)[0] == b"CycloneDX Generator " + CDXGEN.encode(),
                  "generator_version")
            target = Path(tmp) / BOM
            invoke("--spec-version", "1.6", "--no-install-deps", "--fail-on-error",
                   "-t", kind, *options, "-o", str(target), project)
            data = read(under(Path(tmp), BOM))
            if stack == "spring":
                return reconcile_boot(project, data)
            if stack in ("vue", "node"):
                # "optional" alone does not distinguish build tools from runtime dependencies.
                packages = decode(read(source / "package-lock.json"))["packages"]
                dev = {(slot.split("node_modules/")[-1], pkg["version"])
                       for slot, pkg in packages.items() if pkg.get("dev") and "version" in pkg}
                doc = decode(data)
                for item in doc["components"]:
                    name = "/".join(filter(None, (item.get("group"), item["name"])))
                    if (name, item["version"]) in dev:
                        item.setdefault("properties", []).append(
                            {"name": "npm:development", "value": "true"})
                return encode(doc)
            if stack == "go":
                # Local Go modules lack a version. Keep cdxgen's graph identifiers intact.
                doc = decode(data)
                root = doc["metadata"]["component"]
                if root.get("version") == "":
                    root["version"] = cfg["build"]["version"]
                    return encode(doc)
            return data
        except (OSError, subprocess.SubprocessError):
            raise Failure("generation_failed") from None


def manifest(cfg, data, generated, checksum=None):
    spec = validate_bom(data, cfg)
    check(not generated or spec == "1.6", "invalid_bom")
    info = dict(cfg["build"], serviceId=cfg["serviceId"], source=cfg["source"],
                ingestSource="husky", sbomSha256=checksum or digest(data), specVersion=spec,
                origin="cdxgen" if generated else "existing", tool="pointer-ci/1")
    if generated:
        info["cdxgenVersion"] = CDXGEN
    info["idempotencyKey"] = digest(encode(info))
    return info


def prepare(config, cfg, out, validate_only):
    source = under(config.parent, cfg["source"])
    check(source.is_dir(), "missing_source")
    path = under(source, cfg["sbom"])
    generated = not path.exists()
    if generated:
        check(not validate_only, "missing_bom")
        data = generate(source, out, cfg)
    else:
        data = read(path)
    checksum = digest(data)
    if not generated:
        check(checksum == cfg.get("sbomSha256"), "digest_mismatch")
    info = manifest(cfg, data, generated, checksum)
    if not validate_only:
        (out / BOM).write_bytes(data)
        (out / "build.json").write_bytes(encode(info))
    return info


def attachments(cfg, out):
    data = read(under(out, BOM))
    saved = decode(read(under(out, "build.json")))
    checksum = digest(data)
    check(checksum == saved["sbomSha256"], "digest_mismatch")
    # Generated files need an independent digest from the trusted prepare step.
    generated = saved.get("origin") == "cdxgen"
    expected = os.getenv("POINTER_GENERATED_SHA256") if generated else cfg.get("sbomSha256")
    check(expected == checksum, "digest_mismatch")
    info = manifest(cfg, data, generated, checksum)
    check(saved == info, "source_mismatch")
    return data, info


def multipart(cfg, data, key):
    boundary = "pointer-" + key[:48]
    parts = []
    for name, value in sorted(dict(cfg["build"], ingestSource="husky").items()):
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    parts.extend([f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{BOM}"\r\n'
                  'Content-Type: application/vnd.cyclonedx+json\r\n\r\n'.encode(),
                  data, f"\r\n--{boundary}--\r\n".encode()])
    return b"".join(parts), "multipart/form-data; boundary=" + boundary


def retry_after(raw):
    if raw:
        try:
            if raw.isdigit():
                return float(raw)
            return parsedate_to_datetime(raw).timestamp() - time.time()
        except (ValueError, TypeError, OverflowError):
            pass
    return 0


class Client:
    def __init__(self, cfg, result, seconds):
        self.deadline = time.monotonic() + seconds
        self.result = result
        self.host = endpoint(cfg["api"]).netloc
        stage = result["stage"]
        self.cd = stage in ("event", "snapshot")
        route = f"deployments/{stage}s" if self.cd else "sboms/ingest"
        self.path = f'/api/v1/services/{cfg["serviceId"]}/{route}'
        token = os.getenv(cfg["cdTokenEnv" if self.cd else "tokenEnv"], "")
        check(re.fullmatch(r"[!-~]+", token), "missing_credential")
        self.headers = {"Authorization": "Bearer " + token}

    def remaining(self):
        return self.deadline - time.monotonic()

    def wait(self, delay):
        check(delay < self.remaining(), "timeout")
        time.sleep(delay)

    def request(self, body=None, headers=None):
        path = self.path if body else f'{self.path}/jobs/{self.result["jobId"]}'
        while True:
            check(self.remaining() > 0, "timeout")
            conn = HTTPSConnection(self.host, timeout=min(10, self.remaining()))
            delay = 0
            try:
                conn.request("POST" if body else "GET", path, body, self.headers | (headers or {}))
                reply = conn.getresponse()
                code = reply.status
                if code == (202 if body and not self.cd else 200):
                    payload = reply.read(65537)
                    check(len(payload) <= 65536, "invalid_response")
                    if not payload or reply.length:
                        raise HTTPException("incomplete response")
                    return decode(payload)
                if not body and code in (404, 405, 501):
                    raise Failure("poll_unavailable")
                delay = retry_after(reply.getheader("Retry-After"))
            except (OSError, HTTPException):
                code = 0
            finally:
                conn.close()
            reason = f"http_{code}" if code else "connection"
            retries = self.result["retries"]
            check((code in (0, 408, 429) or 500 <= code < 600) and retries < 3, reason)
            self.wait(max(delay, 2**retries + random.random()))
            self.result["retries"] += 1

    def report(self, cfg, out):
        data = read(under(out, "deployment.json"))
        doc = decode(data)
        check(doc["environment"] == cfg["environment"], "environment_mismatch")
        key = self.result["stage"] + "Id"
        check(isinstance(doc[key], str) and doc[key].strip() and doc["observedAt"], "invalid_report")
        if self.result["stage"] == "event":
            check(doc["action"] in ("deploy", "rollback", "remove"), "invalid_report")
            members = [doc]
        else:
            members = doc["members"]
            check(type(doc["complete"]) is bool and isinstance(members, list)
                  and (members or doc["complete"]), "invalid_report")
            for member in members:
                check(type(member["count"]) is int and 0 <= member["count"] <= 1000000, "invalid_report")
        for member in members:
            check(member["buildId"], "invalid_report")
            validate_artifact(member)
        reply = self.request(data, {"Content-Type": "application/json"})
        check(valid_id(reply.get("id")) and reply.get("state") in
              ("partial", "confirmed", "unconfirmed"), "invalid_response")
        self.result.update(status="reported", reportId=reply["id"], state=reply["state"])

    def upload(self, cfg, out):
        data, info = attachments(cfg, out)
        key = info["idempotencyKey"]
        body, mime = multipart(cfg, data, key)
        reply = self.request(body, {"Content-Type": mime, "Idempotency-Key": key})
        check(valid_id(reply.get("jobId")) and reply.get("buildName") == info["buildId"]
              and valid_id(reply.get("sbomId")) and valid_id(reply.get("buildId")), "invalid_response")
        self.result.update(status="accepted", jobId=reply["jobId"], sbomId=reply["sbomId"],
                           buildId=reply["buildId"])

    def poll(self):
        self.result["stage"] = "poll"
        while True:
            reply = self.request()
            status = reply.get("status")
            check(valid_id(reply.get("jobId")) and reply["jobId"] == self.result["jobId"]
                  and status in ("accepted", "processing", "completed", "failed"), "invalid_response")
            self.result["status"] = status
            if status == "failed":
                raise Failure("ingest_failed")
            if status == "completed":
                return
            self.wait(1)


def save(out, result):
    with tempfile.NamedTemporaryFile(dir=out, delete=False) as f:
        f.write(encode(result))
    os.replace(f.name, out / "result.json")


def run(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["validate", "prepare", "upload", "poll", "event", "snapshot"])
    parser.add_argument("config", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("job", nargs="?", type=int)
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args(argv)
    result = dict(stage=args.command, status="failed", retries=0)
    out = None
    try:
        check(0 < args.timeout <= 3600 and (valid_id(args.job) if args.command == "poll" else args.job is None))
        cfg = decode(read(args.config))
        validate_config(cfg, args.command in ("event", "snapshot"))
        absolute = args.out.absolute()
        target = under(Path(absolute.anchor), absolute.relative_to(absolute.anchor))
        if args.command in ("prepare", "validate"):
            check(not target.exists(), "output_exists")
            target.mkdir(mode=0o700)
            out = target
            info = prepare(args.config, cfg, out, args.command == "validate")
            result.update(status="ready", sbomSha256=info["sbomSha256"])
        else:
            check(target.is_dir(), "missing_output")
            out = target
            if args.command == "poll":
                result.update(jobId=args.job, status="unknown")
            client = Client(cfg, result, args.timeout)
            if client.cd:
                client.report(cfg, out)
            else:
                if args.command == "upload":
                    client.upload(cfg, out)
                    save(out, result)
                client.poll()
    except Failure as exc:
        result["reason"] = str(exc)
    except (ValueError, KeyError, AttributeError, TypeError, OSError, RecursionError):
        result["reason"] = "invalid_input_or_response"
    if out:
        try:
            save(out, result)
        except OSError:
            result["reason"] = "result_write_failed"
    return result


if __name__ == "__main__":
    outcome = run(sys.argv[1:])
    print(json.dumps(outcome))
    sys.exit(int("reason" in outcome))
