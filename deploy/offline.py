"""Run from an independently installed copy of the same release tools."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

import release
from release import require, read_json

ROOT = release.DEPLOY.parent


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def docker(*args):
    result = subprocess.run(["docker", *args], capture_output=True)
    require(not result.returncode, "Docker 本機映像與摘要引用")
    return result.stdout.decode().strip()


def refs(version):
    require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", version) and version != "latest", "VERSION")
    deps = re.findall(r"^  +image: (\S+@sha256:[0-9a-f]{64})$", (ROOT/"deploy/compose.yaml").read_text(), re.M)
    require(len(deps) == 2, "固定映像")
    return [f"pointer-{name}:{version}" for name in ("server", "web")] + deps


def identities(names, platform):
    result = {}
    for name in names:
        value = docker("image", "inspect", "--format", "{{.Os}}/{{.Architecture}} {{.Id}}", name)
        require(re.fullmatch(re.escape(platform) + " sha256:[a-f0-9]{64}", value), "平台或映像")
        result[name] = value.split()[1]
    return result


def inventory(folder):
    files = {}
    require(folder.is_dir() and folder.resolve() == folder.absolute(), "封裝路徑")
    for path in folder.rglob("*"):
        require(not path.is_symlink(), "封裝連結")
        if path.is_dir():
            require(str(path.relative_to(folder)) in ("deploy", "db", "db/migrations"), "額外目錄")
            continue
        require(path.is_file() and path.stat().st_nlink == 1, "封裝項目")
        if path != folder/"index.json":
            files[str(path.relative_to(folder))] = [path.stat().st_size, digest(path)]
    return files


def export(folder, version, platform, revision):
    require(re.fullmatch("[a-f0-9]{40}", revision), "Git")
    names = refs(version)
    ids = identities(names, platform)
    record = release.manifest(version, os.environ)
    folder.mkdir(mode=0o700)
    for name in record["files"]:
        src = ROOT/name
        require(src.resolve() == src and src.stat().st_nlink == 1, "來源路徑")
        if name.startswith("db/"):
            require(re.fullmatch(r"db/migrations/(afterMigrate|V\d+__[a-z0-9_]+)\.sql", name), "遷移")
        original = subprocess.run(["git", "show", revision + ":" + name], cwd=ROOT, capture_output=True)
        require(not original.returncode and original.stdout == src.read_bytes(), "Git 部署檔")
        (folder/name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, folder/name)
    (folder/"manifest.json").write_text(json.dumps(record, sort_keys=True))
    docker("image", "save", "-o", str(folder/"images.tar"), *names)
    require(ids == identities(names, platform), "映像漂移")
    index = dict(format=1, revision=revision, platform=platform, version=version,
                 images=ids, files=inventory(folder))
    (folder/"index.json").write_text(json.dumps(index, sort_keys=True))
    print(digest(folder/"index.json"))


def verify(folder, expected, version, platform):
    index = read_json(folder/"index.json")
    require(digest(folder/"index.json") == expected, "封裝摘要")
    names = refs(version)
    require(set(index) == set("format revision platform version images files".split())
            and type(index["format"]) is int and index["format"] == 1
            and re.fullmatch("[a-f0-9]{40}", index["revision"])
            and (version, platform) == (index["version"], index["platform"])
            and set(index["images"]) == set(names) and inventory(folder) == index["files"], "封裝索引")
    record = read_json(folder/"manifest.json")
    expected_files = {str(p.relative_to(ROOT)) for p in (ROOT/"db/migrations").iterdir()}
    expected_files.update("deploy/"+n for n in release.INPUTS)
    require(set(index["files"]) == expected_files | {"manifest.json", "images.tar"}, "封裝清單")
    files = {n: digest(ROOT/n) for n in expected_files}
    require(all(index["files"][n][1] == h for n, h in files.items()), "同版部署檔")
    release.compare(record, dict(files=files, images={n:index["images"][n] for n in names[:2]}, sha256=None))
    return index


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["export", "load", "check"])
    parser.add_argument("folder", type=Path)
    parser.add_argument("--platform", required=True, choices=["linux/amd64", "linux/arm64"])
    parser.add_argument("--revision", default="")
    parser.add_argument("--sha256")
    a = parser.parse_args()
    version = os.getenv("VERSION", "")
    endpoint = os.getenv("DOCKER_HOST") or docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    require(not os.getenv("DOCKER_CONTEXT") and endpoint.startswith("unix:///"), "本機 Docker")
    if a.action == "export":
        return export(a.folder, version, a.platform, a.revision)
    index = verify(a.folder, a.sha256, version, a.platform)
    if a.action == "load":
        for name in refs(version)[:2]:
            require(not docker("image", "ls", "-q", name), "目標標籤已存在")
        docker("image", "load", "-i", str(a.folder/"images.tar"))
    require(identities(refs(version), a.platform) == index["images"], "載入後映像")
    release.compare(read_json(a.folder/"manifest.json"), release.manifest(version, os.environ))
    print("OK")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError):
        raise SystemExit("封裝驗證失敗") from None
