"""Offline Trivy scan. Use a managed, pre-populated cache and a clean environment."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import subprocess

from offline import digest, identities, refs, verify
from release import require, read_json, unique


def utc(value):
    require(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z", value), "UTC")
    return datetime.fromisoformat(value)


def fresh(value):
    age = datetime.now(timezone.utc) - utc(value)
    require(timedelta() <= age <= timedelta(days=7), "快照效期")


def review(identity, scan, sbom, kev, decisions):
    fresh(kev["dateReleased"])
    exploited = {row["cveID"] for row in kev["vulnerabilities"]}
    require(len(exploited) == kev["count"] > 0, "KEV")
    require(scan["Metadata"]["ImageID"] == identity and scan["Results"], "掃描身分")
    require(sbom["bomFormat"] == "CycloneDX" and sbom["components"], "SBOM")
    components = {(c["name"], c.get("version")) for c in sbom["components"]}
    for group in scan["Results"]:
        for item in group.get("Vulnerabilities", []):
            advisory = item["VulnerabilityID"]
            if item["Severity"] in ("LOW", "MEDIUM") and advisory not in exploited:
                continue
            key = dict(image=identity, advisory=advisory, component=item["PkgName"], version=item["InstalledVersion"])
            require((key["component"], key["version"]) in components, "SBOM 元件")
            matches = [d for d in decisions if key.items() <= d.items()]
            require(len(matches) == 1, "逐項裁決")
            d = matches[0]
            require(set(d) == set(key) | set("action owner approver expires impact reason mitigation evidence fix".split())
                    and all(type(v) is str and v.strip() for v in d.values())
                    and d["action"] in ("exception", "not-applicable")
                    and d["owner"] != d["approver"] and utc(d["expires"]) > datetime.now(timezone.utc),
                    "裁決內容與期限")


def trivy(*args):
    result = subprocess.run(["trivy", *args], capture_output=True, timeout=900)
    require(not result.returncode, "Trivy")
    return json.loads(result.stdout.decode(), object_pairs_hook=unique)


def check_decisions(decisions, candidate):
    require(set(decisions) == {"format", "candidate", "items"} and type(decisions["format"]) is int
            and decisions["format"] == 1 and decisions["candidate"] == candidate
            and isinstance(decisions["items"], list), "裁決索引")


def recheck(folder, candidate, index, expected):
    """Re-evaluate the frozen scanner outputs at apply and at confirmation."""
    receipt = folder/"passed.json"
    require(digest(receipt) == expected, "掃描收據摘要")
    record = read_json(receipt)
    require(set(record) == set("format candidate reports tool kev decisions at".split())
            and type(record["format"]) is int and record["format"] == 1
            and record["candidate"] == candidate, "掃描收據")
    fresh(record["at"])
    fresh(record["tool"]["VulnerabilityDB"]["UpdatedAt"])
    require(record["tool"]["Version"], "掃描版本")
    for name in ("kev", "decisions"):
        require(digest(folder/(name+".json")) == record[name], "裁決與快照")
    kev = read_json(folder/"kev.json", 32<<20)
    decisions = read_json(folder/"decisions.json")
    check_decisions(decisions, candidate)
    require(len(index["images"]) == 4 and len(record["reports"]) == 8, "映像報告數量")
    for i, identity in enumerate(index["images"].values()):
        pair = []
        for fmt in ("json", "cyclonedx"):
            path = folder/f"{i}.{fmt}"
            require(digest(path) == record["reports"][path.name], "掃描或 SBOM 摘要")
            pair.append(read_json(path, 128<<20))
        review(identity, *pair, kev, decisions["items"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "kev", "decisions", "out"):
        p.add_argument(name, type=Path)
    p.add_argument("--sha256", required=True)
    p.add_argument("--platform", required=True, choices=["linux/arm64", "linux/amd64"])
    a = p.parse_args()
    version = os.environ["VERSION"]
    index = verify(a.bundle, a.sha256, version, a.platform)
    kev, decisions = read_json(a.kev, 32<<20), read_json(a.decisions)
    check_decisions(decisions, a.sha256)
    require(identities(refs(version), a.platform) == index["images"], "掃描目標")
    tool = trivy("version", "--format", "json")
    require(tool["Version"], "掃描版本")
    fresh(tool["VulnerabilityDB"]["UpdatedAt"])
    a.out.mkdir(mode=0o700)
    for name in ("kev", "decisions"):
        (a.out/(name+".json")).write_bytes(getattr(a, name).read_bytes())
    reports = {}
    for i, (name, identity) in enumerate(index["images"].items()):
        pair = []
        for fmt in ("json", "cyclonedx"):
            result = trivy("image", "--image-src", "docker", "--offline-scan", "--skip-db-update",
                           "--skip-java-db-update", "--scanners", "vuln", "--format", fmt, name)
            path = a.out/f"{i}.{fmt}"
            path.write_text(json.dumps(result))
            reports[path.name] = digest(path)
            pair.append(result)
        review(identity, *pair, kev, decisions["items"])
    require(identities(refs(version), a.platform) == index["images"], "映像漂移")
    (a.out/"passed.json").write_text(json.dumps(dict(format=1, candidate=a.sha256, reports=reports,
        tool=tool, kev=digest(a.kev), decisions=digest(a.decisions), at=datetime.now(timezone.utc).isoformat().replace("+00:00","Z"))))


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, AttributeError):
        raise SystemExit("掃描未完成或資料格式錯誤") from None
