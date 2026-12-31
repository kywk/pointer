"""Offline Trivy scan. Use a managed, pre-populated cache and a clean environment."""
import argparse
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess

from offline import identities, refs, verify
from release import require, unique


JSON_LIMIT = 1 << 20
KEV_LIMIT = 32 << 20
REPORT_LIMIT = 128 << 20
SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def nonblank(value):
    return isinstance(value, str) and bool(value.strip())


def objects(value, field):
    require(isinstance(value, list) and all(isinstance(row, dict) for row in value), field)
    return value


def utc(value):
    require(isinstance(value, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z", value), "UTC")
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        raise SystemExit("請檢查 UTC") from None


def fresh(value):
    age = datetime.now(timezone.utc) - utc(value)
    require(timedelta() <= age <= timedelta(days=7), "快照效期")


def check_kev(kev):
    fresh(kev.get("dateReleased"))
    ids = [row.get("cveID") for row in objects(kev.get("vulnerabilities"), "KEV")]
    require(all(isinstance(cve, str) and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve) for cve in ids)
            and type(kev.get("count")) is int and len(set(ids)) == len(ids) == kev["count"] > 0, "KEV")
    return set(ids)


def scan_purl(row, key):
    identifier = row.get(key, {})
    require(isinstance(identifier, dict), "掃描套件識別")
    purl = identifier.get("PURL", "")
    require(isinstance(purl, str) and (not purl or purl.startswith("pkg:")), "掃描套件識別")
    return purl


def scan_inventory(name, identity, scan, version):
    metadata = scan.get("Metadata")
    tool = scan.get("Trivy", {"Version": version})
    require(type(scan.get("SchemaVersion")) is int and scan["SchemaVersion"] == 2
            and (scan.get("ArtifactType"), scan.get("ArtifactName")) == ("container_image", name)
            and isinstance(metadata, dict) and metadata.get("ImageID") == identity
            and isinstance(tool, dict) and tool.get("Version") == version and not tool.get("Server"), "掃描身分")
    packages, findings = [], []
    for group in objects(scan.get("Results"), "掃描結果"):
        require(group.get("Class") in ("os-pkgs", "lang-pkgs") and nonblank(group.get("Type"))
                and nonblank(group.get("Target")) and not group.get("ExperimentalModifiedFindings"), "掃描結果")
        packages.extend(objects(group.get("Packages", []), "掃描套件"))
        # Trivy omits an empty Vulnerabilities slice from a completed result.
        findings.extend(objects(group.get("Vulnerabilities", []), "掃描發現"))
    require(all(nonblank(pkg.get("Name")) and isinstance(pkg.get("Version", ""), str) for pkg in packages)
            and any(nonblank(pkg.get("Version")) for pkg in packages), "掃描套件")
    purls = {scan_purl(pkg, "Identifier") for pkg in packages} - {""}
    return purls, findings


def sbom_inventory(name, identity, sbom):
    metadata = sbom.get("metadata")
    require(sbom.get("bomFormat") == "CycloneDX" and sbom.get("specVersion") in ("1.4", "1.5", "1.6", "1.7")
            and type(sbom.get("version")) is int and sbom["version"] > 0 and isinstance(metadata, dict), "SBOM")
    root = metadata.get("component")
    require(isinstance(root, dict) and (root.get("type"), root.get("name")) == ("container", name)
            and nonblank(root.get("bom-ref")), "SBOM 映像身分")
    image_ids = [p.get("value") for p in objects(root.get("properties"), "SBOM 映像身分")
                 if p.get("name") == "aquasecurity:trivy:ImageID"]
    require(image_ids == [identity], "SBOM 映像身分")

    component_refs = {root["bom-ref"]}
    libraries = {}
    for component in objects(sbom.get("components"), "SBOM 元件"):
        ref, kind, component_name = (component.get(k) for k in ("bom-ref", "type", "name"))
        require(nonblank(ref) and ref not in component_refs and nonblank(kind) and nonblank(component_name), "SBOM 元件")
        component_refs.add(ref)
        if kind == "library":
            purl, version, group = (component.get(k, "") for k in ("purl", "version", "group"))
            require(all(isinstance(v, str) for v in (purl, version, group))
                    and (not purl or purl.startswith("pkg:")), "SBOM 套件")
            if group:
                separator = "/" if group.startswith("@") else ":"
                component_name = group + separator + component_name
            libraries[ref] = (purl, component_name, version)
    require(any(nonblank(version) for _, _, version in libraries.values()), "SBOM 套件")

    findings = {}
    for item in objects(sbom.get("vulnerabilities", []), "SBOM 漏洞"):
        advisory = item.get("id")
        affected = objects(item.get("affects"), "SBOM 漏洞元件")
        require(nonblank(advisory) and affected, "SBOM 漏洞")
        for target in affected:
            ref = target.get("ref")
            require(nonblank(ref) and ref in libraries, "SBOM 漏洞元件")
            purl, component_name, _ = libraries[ref]
            versions = objects(target.get("versions"), "SBOM 漏洞版本")
            require(versions, "SBOM 漏洞版本")
            for row in versions:
                version = row.get("version")
                require(nonblank(version) and row.get("status") == "affected", "SBOM 漏洞版本")
                findings.setdefault(advisory, set()).add((purl, component_name, version))
    return {purl for purl, _, _ in libraries.values()} - {""}, findings


def review(name, identity, scan, sbom, exploited, decisions, version):
    package_purls, findings = scan_inventory(name, identity, scan, version)
    sbom_purls, affected = sbom_inventory(name, identity, sbom)
    require(package_purls <= sbom_purls, "SBOM 套件清冊")
    matched = set()
    for item in findings:
        advisory, component, installed = (item.get(k) for k in ("VulnerabilityID", "PkgName", "InstalledVersion"))
        severity, aliases = item.get("Severity"), item.get("VendorIDs", [])
        require(all(nonblank(v) for v in (advisory, component, installed)) and severity in SEVERITIES
                and isinstance(aliases, list) and all(nonblank(alias) for alias in aliases), "掃描發現")
        purl = scan_purl(item, "PkgIdentifier")
        matches = {(pkg_purl, name, version) for pkg_purl, name, version in affected.get(advisory, ())
                   if version == installed and (pkg_purl == purl if purl else name == component)}
        require(matches, "SBOM 漏洞元件")
        matched.update((advisory, coord) for coord in matches)
        if severity in ("LOW", "MEDIUM") and advisory not in exploited and exploited.isdisjoint(aliases):
            continue
        key = dict(image=identity, advisory=advisory, component=component, version=installed)
        rows = [d for d in decisions if key.items() <= d.items()]
        require(len(rows) == 1, "逐項裁決")
        decision = rows[0]
        require(set(decision) == set(key) | set("action owner approver expires impact reason mitigation evidence fix".split())
                and all(nonblank(v) for v in decision.values())
                and decision["action"] in ("exception", "not-applicable")
                and decision["owner"].strip() != decision["approver"].strip()
                and utc(decision["expires"]) > datetime.now(timezone.utc), "裁決內容與期限")
    require(len(matched) == sum(map(len, affected.values())), "掃描與 SBOM 漏洞清單")


def json_object(raw):
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise SystemExit("無法讀取掃描 JSON") from None
    require(isinstance(data, dict), "掃描 JSON")
    return data


def read_bytes(path, limit):
    require(path.is_file() and not path.is_symlink(), "掃描證據檔案")
    try:
        with path.open("rb") as stream:
            raw = stream.read(limit + 1)
    except OSError:
        raise SystemExit("無法讀取掃描證據") from None
    require(len(raw) <= limit, "掃描證據大小")
    return raw


def frozen_json(path, expected, limit=JSON_LIMIT):
    raw = read_bytes(path, limit)
    require(sha256(raw).hexdigest() == expected, "掃描證據摘要")
    return json_object(raw)


def trivy(*args):
    # Ambient Trivy settings can suppress findings or change the scan source.
    env = {k: v for k, v in os.environ.items() if not k.startswith("TRIVY_") or k == "TRIVY_CACHE_DIR"}
    env.update(TRIVY_SKIP_VERSION_CHECK="true", TRIVY_DISABLE_TELEMETRY="true")
    try:
        result = subprocess.run(["trivy", "--config", "", *args], env=env, capture_output=True, timeout=900)
    except (OSError, subprocess.TimeoutExpired):
        raise SystemExit("Trivy 執行失敗") from None
    require(result.returncode == 0 and 0 < len(result.stdout) <= REPORT_LIMIT, "Trivy 執行結果")
    return result.stdout


def check_tool(tool):
    require(isinstance(tool, dict) and nonblank(tool.get("Version"))
            and isinstance(tool.get("VulnerabilityDB"), dict), "掃描版本與資料庫")
    fresh(tool["VulnerabilityDB"].get("UpdatedAt"))


def check_images(images, names):
    require(isinstance(images, dict) and len(images) == 4 and images.keys() == set(names)
            and all(isinstance(image, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", image) for image in images.values())
            and len(set(images.values())) == 4, "四個掃描映像")


def check_decisions(decisions, candidate):
    require(set(decisions) == {"format", "candidate", "items"} and type(decisions["format"]) is int
            and decisions["format"] == 1 and decisions["candidate"] == candidate, "裁決索引")
    return objects(decisions["items"], "裁決索引")


def review_reports(folder, candidate, images, record):
    require(set(record) == set("format candidate reports tool kev decisions at".split())
            and type(record["format"]) is int and record["format"] == 1
            and record["candidate"] == candidate, "掃描收據")
    fresh(record["at"])
    tool = record["tool"]
    check_tool(tool)
    exploited = check_kev(frozen_json(folder/"kev.json", record["kev"], KEV_LIMIT))
    decisions = check_decisions(frozen_json(folder/"decisions.json", record["decisions"]), candidate)
    reports = record["reports"]
    require(isinstance(reports, dict)
            and reports.keys() == {f"{i}.{fmt}" for i in range(4) for fmt in ("json", "cyclonedx")}, "四個映像的掃描與 SBOM")
    for i, (name, identity) in enumerate(images.items()):
        scan_name, sbom_name = f"{i}.json", f"{i}.cyclonedx"
        scan = frozen_json(folder/scan_name, reports[scan_name], REPORT_LIMIT)
        sbom = frozen_json(folder/sbom_name, reports[sbom_name], REPORT_LIMIT)
        review(name, identity, scan, sbom, exploited, decisions, tool["Version"])


def recheck(folder, candidate, index, expected):
    """Re-evaluate the frozen scanner outputs at apply and at confirmation."""
    images = index["images"]
    check_images(images, refs(index["version"]))
    review_reports(folder, candidate, images, frozen_json(folder/"passed.json", expected))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "kev", "decisions", "out"):
        p.add_argument(name, type=Path)
    p.add_argument("--sha256", required=True)
    p.add_argument("--platform", required=True, choices=["linux/arm64", "linux/amd64"])
    a = p.parse_args()
    version = os.environ["VERSION"]
    index = verify(a.bundle, a.sha256, version, a.platform)
    names, images = refs(version), index["images"]
    check_images(images, names)
    require(identities(names, a.platform) == images, "掃描目標")
    tool = json_object(trivy("version", "--format", "json"))
    check_tool(tool)
    kev, decisions = read_bytes(a.kev, KEV_LIMIT), read_bytes(a.decisions, JSON_LIMIT)
    a.out.mkdir(mode=0o700)
    (a.out/"kev.json").write_bytes(kev)
    (a.out/"decisions.json").write_bytes(decisions)
    options = ("--ignorefile", os.devnull, "--severity", ",".join(SEVERITIES), "--list-all-pkgs")
    reports = {}
    for i, name in enumerate(images):
        scan_path, sbom_path = a.out/f"{i}.json", a.out/f"{i}.cyclonedx"
        scan = trivy("image", "--image-src", "docker", "--platform", a.platform, "--offline-scan", "--skip-db-update",
                     "--skip-java-db-update", "--scanners", "vuln", "--show-suppressed", "--format", "json", *options, name)
        scan_path.write_bytes(scan)
        sbom = trivy("convert", "--format", "cyclonedx", *options, str(scan_path.resolve()))
        sbom_path.write_bytes(sbom)
        reports[scan_path.name] = sha256(scan).hexdigest()
        reports[sbom_path.name] = sha256(sbom).hexdigest()
    require(identities(names, a.platform) == images, "映像漂移")
    require(json_object(trivy("version", "--format", "json")) == tool, "掃描版本或資料庫漂移")
    record = dict(format=1, candidate=a.sha256, reports=reports, tool=tool,
                  kev=sha256(kev).hexdigest(), decisions=sha256(decisions).hexdigest(),
                  at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))
    review_reports(a.out, a.sha256, images, record)
    pending = a.out/".passed.json"
    pending.write_text(json.dumps(record), encoding="utf-8")
    pending.replace(a.out/"passed.json")


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, AttributeError):
        raise SystemExit("掃描未完成或資料格式錯誤") from None
