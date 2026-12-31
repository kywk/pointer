"""Synthetic signing-side review. Run in an isolated copy with TMPDIR set."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

script = Path(__file__).resolve().parents[1] / "evidence.py"
candidate, platform = "a"*64, "linux/arm64"
now = datetime.now(timezone.utc)


def stamp(hours):
    return (now + timedelta(hours=hours)).isoformat().replace("+00:00", "Z")


def run(root, rows, success=False):
    raw = json.dumps(dict(format=1, risk="c"*64, entries=rows)).encode()
    (root/"index.json").write_bytes(raw)
    result = subprocess.run([sys.executable, "-B", script, "index.json", candidate, platform,
                             "--originals", root], capture_output=True, text=True, timeout=5)
    output = result.stdout + result.stderr
    assert "PRIVATE" not in output and "Traceback" not in output and candidate not in output
    assert (result.returncode == 0) == success, output
    if success:
        assert "evidence=" + hashlib.sha256(raw).hexdigest() in output
    else:
        assert not result.stdout
    return output


with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
    root = Path(tmp) / "PRIVATE-store"
    rows = []
    for site in ("connected", "isolated"):
        (root/site).mkdir(parents=True)
        for i in range(1, 12):
            case = f"R{i:02}"
            ref = f"{site}/{case}"
            data = b"PRIVATE\x00" + ref.encode()
            (root/ref).write_bytes(data)
            rows.append(dict(site=site, case=case, candidate=candidate, platform=platform, tool="test",
                             database="17", actor="PRIVATE", at=stamp(-1), expires=stamp(1),
                             result="pass", ref=ref, sha256=hashlib.sha256(data).hexdigest()))
    run(root, rows, success=True)
    alias = root.parent/"PRIVATE-alias"
    alias.symlink_to(root)
    run(alias, rows)

    # All path substitutions point to matching bytes, even the external file.
    original = root/rows[0]["ref"]
    outside = root.parent/"PRIVATE-out"
    outside.write_bytes(original.read_bytes())
    (root/"PRIVATE-dir").symlink_to(root/"connected")
    (root/"PRIVATE-leaf").symlink_to(original)
    (root/"PRIVATE-hard").hardlink_to(outside)
    os.mkfifo(root/"PRIVATE-fifo")
    for ref in ("../PRIVATE-out", str(outside), "PRIVATE-dir/R01", "PRIVATE-leaf",
                "PRIVATE-hard", "PRIVATE-fifo", "connected/../connected/R01"):
        output = run(root, [dict(rows[0], ref=ref), *rows[1:]])
        assert "connected R01 原件缺失或不可讀" in output, ref

    rows[0]["candidate"] = "b"*64
    rows[1]["result"] = "unverified"
    (root/"isolated/R10").unlink()
    (root/"isolated/R11").write_bytes(b"PRIVATE")
    output = run(root, rows[:2] + rows[3:])
    for issue in ("connected R01 索引列無效", "connected R02 索引列無效",
                  "connected R03 缺列，補證主責 平台維運", "isolated R10 原件缺失或不可讀，補證主責 值班主管",
                  "isolated R11 原件摘要不符，補證主責 儲存庫管理員"):
        assert issue in output, output
print("Offline originals OK")
