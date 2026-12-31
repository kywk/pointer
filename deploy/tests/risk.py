"""Synthetic Trivy reports and offline receipt regression checks."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import risk


now = datetime.now(timezone.utc)
candidate, platform = "a"*64, "linux/arm64"
version, scanner_version = "fixture-21", "0.77.0"
names = risk.refs(version)
images = {name: "sha256:"+str(i)*64 for i, name in enumerate(reversed(names), 1)}
index = dict(images=images, version=version)
image = names[3]
identity = images[image]
image_id_property = "aquasecurity:trivy:ImageID"
cve, advisory = "CVE-2099-0001", "GHSA-fixture"
purl = "pkg:maven/org.example/demo@1.2.3"
finding = dict(VulnerabilityID=advisory, VendorIDs=[cve], PkgName="org.example:demo", InstalledVersion="1.2.3",
               PkgIdentifier=dict(PURL=purl), Severity="LOW")


def stamp(days):
    return (now + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def reports(name, image_id, items=()):
    # Trivy emits group/name for Maven coordinates and omits empty finding arrays in JSON.
    result = dict(Target="app/demo.jar", Class="lang-pkgs", Type="jar",
                  Packages=[dict(Name="org.example:demo", Version="1.2.3", Identifier=dict(PURL=purl))])
    scan = dict(SchemaVersion=2, ArtifactName=name, ArtifactType="container_image", Metadata=dict(ImageID=image_id),
                Trivy=dict(Version=scanner_version), Results=[result])
    root = {"type": "container", "name": name, "bom-ref": "container-root", "properties": [
        dict(name=image_id_property, value=image_id),
        dict(name="aquasecurity:trivy:RepoDigest", value="example.invalid/demo@sha256:"+"e"*64),
    ]}
    library = {"type": "library", "name": "demo", "group": "org.example", "version": "1.2.3",
               "bom-ref": purl, "purl": purl}
    sbom = dict(bomFormat="CycloneDX", specVersion="1.6", version=1, metadata=dict(component=root),
                components=[{"type": "application", "name": "app/demo.jar", "bom-ref": "application"}, library],
                vulnerabilities=[])
    if items:
        result["Vulnerabilities"] = list(items)
        sbom["vulnerabilities"] = [dict(id=item["VulnerabilityID"], affects=[dict(
            ref=purl, versions=[dict(version=item["InstalledVersion"], status="affected")])]) for item in items]
    return scan, sbom


scan, sbom = reports(image, identity, [finding])
kev = dict(vulnerabilities=[dict(cveID=cve)], count=1, dateReleased=stamp(0))
decision = dict(image=identity, component=finding["PkgName"], version=finding["InstalledVersion"], advisory=advisory,
                action="exception", owner="ops", approver="security", expires=stamp(1), impact="review",
                reason="fixture", mitigation="isolated", evidence="case-1", fix="2")
tool = dict(Version=scanner_version, VulnerabilityDB=dict(Version=2, UpdatedAt=stamp(-1)))


def reject(message, operation, *args, **kwargs):
    try:
        operation(*args, **kwargs)
    except SystemExit as error:
        assert message in str(error) and "fixture-private-scan-detail" not in str(error), str(error)
        return
    raise AssertionError(f"invalid fixture accepted ({message})")


def review(**changes):
    args = dict(name=image, identity=identity, scan=scan, sbom=sbom, exploited={cve}, decisions=[decision],
                version=scanner_version)
    risk.review(**(args | changes))


review()
review(exploited=set(), decisions=[])
without_purl = {key: value for key, value in finding.items() if key != "PkgIdentifier"}
fallback_scan, fallback_sbom = reports(image, identity, [without_purl])
review(scan=fallback_scan, sbom=fallback_sbom)
reject("逐項裁決", review, decisions=[])
reject("逐項裁決", review, decisions=[decision, decision])
reject("裁決內容與期限", review, decisions=[dict(decision, expires=stamp(-1))])
reject("裁決內容與期限", review, decisions=[dict(decision, approver=" ops ")])
for severity in ("HIGH", "CRITICAL", "UNKNOWN"):
    severity_scan, severity_sbom = reports(image, identity, [dict(finding, Severity=severity)])
    reject("逐項裁決", review, scan=severity_scan, sbom=severity_sbom, exploited=set(), decisions=[])
reject("快照效期", risk.check_kev, dict(kev, dateReleased=stamp(-30)))
reject("KEV", risk.check_kev, dict(kev, vulnerabilities=kev["vulnerabilities"]*2))

result = scan["Results"][0]
reject("掃描身分", review, scan=dict(scan, Metadata=dict(ImageID="sha256:"+"0"*64)))
reject("掃描套件", review, scan=dict(scan, Results=[dict(result, Packages=[])]))
reject("掃描結果", review, scan=dict(scan, Results=[{}]))
reject("掃描結果", review, scan=dict(scan, Results=[dict(result, ExperimentalModifiedFindings=[{}])]))
reject("掃描發現", review, scan=dict(scan, Results=[dict(result, Vulnerabilities=None)]))
reject("掃描發現", review, scan=dict(scan, Results=[dict(result, Vulnerabilities=[dict(finding, PkgName="")])]))
clean_scan, _ = reports(image, identity)
reject("掃描與 SBOM 漏洞清單", review, scan=clean_scan)
reject("SBOM 套件", review, sbom=dict(sbom, components=sbom["components"][:1]))
reject("SBOM 漏洞元件", review, sbom=dict(sbom, vulnerabilities=[dict(id=advisory, affects=[dict(ref="missing")])]))
wrong_version = dict(id=advisory, affects=[dict(ref=purl, versions=[dict(version="0", status="affected")])])
reject("SBOM 漏洞元件", review, sbom=dict(sbom, vulnerabilities=[wrong_version]))
root = sbom["metadata"]["component"]
duplicate = dict(root, properties=root["properties"] + [root["properties"][0]])
reject("SBOM 映像身分", review, sbom=dict(sbom, metadata=dict(component=duplicate)))
print("Synthetic Trivy report checks OK")

import evidence
rows = [dict(case=case, candidate=candidate, platform=platform, site=site, tool="test", database="17",
             at=stamp(-1), actor="qa", result="pass", expires=stamp(1), ref="test", sha256="b"*64)
        for site in evidence.SITES for case in evidence.CASES]
evidence.check(dict(format=1, risk="c"*64, entries=rows), candidate, platform)
for bad in ([r for r in rows if r["case"] != "R10"], rows+rows,
            [dict(rows[0], candidate="b"*64), *rows[1:]]):
    try:
        evidence.check(dict(format=1, risk="c"*64, entries=bad), candidate, platform)
    except SystemExit:
        continue
    raise AssertionError("accepted invalid evidence")
print("Evidence checks OK")


def encode(data):
    return (json.dumps(data, indent=2) + "\n").encode()


with TemporaryDirectory() as tmp:
    folder = Path(tmp)
    kev_path, decisions_path = folder/"kev.json", folder/"decisions.json"
    kev_path.write_bytes(encode(kev))
    decisions_path.write_bytes(encode(dict(format=1, candidate=candidate, items=[decision])))
    report_pairs = {name: reports(name, image_id, [finding] if name == image else []) for name, image_id in images.items()}
    sensitive = b"fixture-private-scan-detail"

    def run(out, failure=None):
        commands = []
        last_image = next(reversed(images))

        def scanner(command, *, env, capture_output, timeout):
            assert command[:3] == ["trivy", "--config", ""] and capture_output and timeout == 900
            assert {key for key in env if key.startswith("TRIVY_")} == {
                "TRIVY_CACHE_DIR", "TRIVY_SKIP_VERSION_CHECK", "TRIVY_DISABLE_TELEMETRY",
            }
            assert env["TRIVY_CACHE_DIR"] == tmp
            kind, target = command[3], command[-1]
            commands.append(kind)
            if kind == "version":
                data = tool
                if failure == "database drift" and len(commands) > 1:
                    data = dict(tool, VulnerabilityDB=dict(tool["VulnerabilityDB"], UpdatedAt=stamp(0)))
            else:
                assert command[command.index("--ignorefile")+1] == os.devnull and "--list-all-pkgs" in command
                assert command[command.index("--severity")+1] == "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL"
                if kind == "image":
                    assert command[command.index("--platform")+1] == platform
                    assert command[command.index("--image-src")+1] == "docker"
                    assert command[command.index("--scanners")+1] == "vuln"
                    assert {"--offline-scan", "--skip-db-update", "--skip-java-db-update", "--show-suppressed"} <= set(command)
                    data = report_pairs[target][0]
                    if failure == "exit status" and target == last_image:
                        return CompletedProcess(command, 1, encode(data), sensitive)
                else:
                    assert kind == "convert" and command[command.index("--format")+1] == "cyclonedx"
                    raw_scan = Path(target).read_bytes()
                    name = json.loads(raw_scan)["ArtifactName"]
                    assert raw_scan == encode(report_pairs[name][0])
                    data = report_pairs[name][1]
                    if name == last_image:
                        if failure == "timeout":
                            raise TimeoutExpired(command, timeout, output=sensitive, stderr=sensitive)
                        if failure == "malformed JSON":
                            return CompletedProcess(command, 0, b"{" + sensitive, b"")
            return CompletedProcess(command, 0, encode(data), b"")

        args = ["risk.py", str(folder/"bundle"), str(kev_path), str(decisions_path), str(out),
                "--sha256", candidate, "--platform", platform]
        settings = dict(VERSION=version, TRIVY_CACHE_DIR=tmp, TRIVY_IGNORE_UNFIXED="true", TRIVY_SKIP_DIRS="app")
        with (patch.object(sys, "argv", args), patch.dict(os.environ, settings), patch.object(risk, "verify", return_value=index),
              patch.object(risk, "identities", return_value=images), patch.object(risk.subprocess, "run", side_effect=scanner)):
            risk.main()
        assert commands == ["version", *["image", "convert"]*4, "version"]

    out = folder/"complete"
    run(out)
    receipt_path = out/"passed.json"
    receipt = receipt_path.read_bytes()
    receipt_hash = sha256(receipt).hexdigest()
    assert (out/"kev.json").read_bytes() == kev_path.read_bytes()
    assert (out/"decisions.json").read_bytes() == decisions_path.read_bytes()
    risk.recheck(out, candidate, index, receipt_hash)
    for bad_images in (dict(list(images.items())[:-1]), images | {names[0]: images[names[1]]},
                       {"other:fixture": images[names[0]], **{name: images[name] for name in names[1:]}}):
        reject("四個掃描映像", risk.recheck, out, candidate, dict(index, images=bad_images), receipt_hash)

    report = out/"1.cyclonedx"
    swapped = (out/"0.cyclonedx").read_bytes()
    report.write_bytes(swapped)
    reject("掃描證據摘要", risk.recheck, out, candidate, index, receipt_hash)
    data = json.loads(receipt)
    data["reports"][report.name] = sha256(swapped).hexdigest()
    receipt_path.write_bytes(encode(data))
    reject("SBOM 映像身分", risk.recheck, out, candidate, index, sha256(encode(data)).hexdigest())
    data["reports"]["extra.json"] = data["reports"].pop("3.json")
    receipt_path.write_bytes(encode(data))
    reject("四個映像的掃描與 SBOM", risk.recheck, out, candidate, index, sha256(encode(data)).hexdigest())

    for failure, message in (("exit status", "Trivy 執行結果"), ("timeout", "Trivy 執行失敗"),
                             ("malformed JSON", "無法讀取掃描 JSON"), ("database drift", "掃描版本或資料庫漂移")):
        failed = folder/failure
        reject(message, run, failed, failure)
        assert (failed/"2.cyclonedx").is_file() and not (failed/"passed.json").exists(), failure
print("Synthetic scan and frozen receipt checks OK")
