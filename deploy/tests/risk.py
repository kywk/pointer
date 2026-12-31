import json
from tempfile import TemporaryDirectory
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import risk

now = datetime.now(timezone.utc)
def stamp(days):
    return (now + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")

identity = "sha256:"+"1"*64
finding = dict(VulnerabilityID="CVE-2026-1000", PkgName="demo", InstalledVersion="1", Severity="LOW")
scan = dict(Metadata=dict(ImageID=identity), Results=[dict(Vulnerabilities=[finding])])
sbom = dict(bomFormat="CycloneDX", components=[dict(name="demo", version="1")])
kev = dict(vulnerabilities=[dict(cveID=finding["VulnerabilityID"])], count=1, dateReleased=stamp(0))
decision = dict(image=identity, component="demo", version="1", advisory=finding["VulnerabilityID"],
                action="exception", owner="ops", approver="security", expires=stamp(1), impact="review",
                reason="fixture", mitigation="isolated", evidence="case-1", fix="2")

def reject(**changes):
    args = dict(identity=identity, scan=scan, sbom=sbom, kev=kev, decisions=[decision])
    try:
        risk.review(**(args | changes))
    except SystemExit:
        return
    raise AssertionError("invalid risk accepted")

risk.review(identity, scan, sbom, kev, [decision])
reject(decisions=[])
reject(decisions=[dict(decision, expires=stamp(-1))])
reject(identity="sha256:"+"0"*64)
reject(kev=dict(kev, dateReleased=stamp(-30)))
reject(sbom=dict(sbom, components=[]))
reject(scan=dict(scan, Results=[]))
finding["Severity"] = "HIGH"
reject(kev=dict(kev, vulnerabilities=[dict(cveID="CVE-2026-2000")]), decisions=[])
print("Risk checks OK")

import evidence
candidate, platform = "a"*64, "linux/arm64"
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

with TemporaryDirectory() as tmp:
    folder = Path(tmp)
    def save(name, data):
        file = folder/name
        file.write_text(json.dumps(data))
        return risk.digest(file)
    hashes = {}
    images = {}
    for i in range(4):
        image = "sha256:"+str(i)*64
        images[str(i)] = image
        hashes[f"{i}.json"] = save(f"{i}.json", dict(scan, Metadata=dict(ImageID=image)))
        hashes[f"{i}.cyclonedx"] = save(f"{i}.cyclonedx", sbom)
    record = dict(format=1, candidate=candidate, reports=hashes, at=stamp(0),
                  tool=dict(Version="fixture", VulnerabilityDB=dict(UpdatedAt=stamp(-1))),
                  kev=save("kev.json", kev), decisions=save("decisions.json", dict(
                      format=1, candidate=candidate, items=[dict(decision, image=i) for i in images.values()])))
    receipt = save("passed.json", record)
    risk.recheck(folder, candidate, dict(images=images), receipt)
    save("2.json", {})
    try:
        risk.recheck(folder, candidate, dict(images=images), receipt)
    except SystemExit:
        pass
    else:
        raise AssertionError("changed scan accepted")
print("Frozen risk checks OK")
