"""One minute of independent monitoring. Input is a restricted aggregate export."""
import argparse
from datetime import datetime, timezone
import fcntl
import json
import math
import os
from pathlib import Path
import re
import subprocess
import tempfile
import uuid

from release import read_json, require
from risk import utc
from verify import verify


def levels(sample):
    def metric(key, evaluate):
        value = sample.get(key)
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            return "unknown"
        return evaluate(value)

    def low(warn, urgent):
        return lambda n: "critical" if n < urgent else "warning" if n < warn else "ok"

    return {
        "https": "ok" if sample.get("https") is True else "unknown",
        "worker": metric("heartbeatSeconds", lambda n: "critical" if n > 120 else "ok"),
        "source": metric("missedPeriods", lambda n: "critical" if n > 2 else "ok"),
        "dispatch": metric("firstSeconds", lambda n: "critical" if n > 60 else "ok"),
        "pending": metric("oldestSeconds", lambda n: "warning" if n > 60 else "ok"),
        "retries": metric("retries", lambda n: "warning" if n else "ok"),
        "uncertain": metric("unknown", lambda n: "critical" if n else "ok"),
        "vault": metric("copyHours", lambda n: "critical" if n >= 24 else "warning" if n >= 18 else "ok")
                 if sample.get("readable") is True and sample.get("locked") is True else "unknown",
        "disk": metric("freePercent", lambda n: low(20, 10)(n) if n <= 100 else "unknown"),
        "tls": metric("tlsDays", lambda n: "critical" if n <= 7 else "warning" if n <= 30 else "ok"),
    }


def advance(state, sample, minute):
    previous = state.get("minute", -1)
    require(previous <= minute, "監測時鐘")
    if previous == minute:
        return
    if previous >= 0 and minute > previous + 1:
        for missing in range(previous + 1, min(previous + 3, minute)):
            advance(state, {}, missing)
        state["minute"] = minute-1
    state["minute"] = minute
    for key, level in levels(sample).items():
        row = state["signals"].setdefault(key, dict(sent="ok", last=None, count=0))
        row["count"] = row["count"]+1 if row["last"] == level else 1
        row["last"] = level
        if row["sent"] == level:
            continue
        if row["count"] < 2 and (level in ("ok", "unknown") or key == "worker"):
            continue
        row["sent"] = level
        state["queue"].append(dict(scope=state["scope"], signal=key, level=level,
                                   minute=minute, id=uuid.uuid4().hex))


def save(path, state):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        out.write(json.dumps(state).encode())
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)


def deliver(state, config, path):
    while state["queue"]:
        event = state["queue"][0]
        channels = ["fallback"] if event["level"] == "critical" else ["primary", "fallback"]
        for channel in channels:
            try:
                result = subprocess.run([config[channel]], input=json.dumps(event).encode(),
                    capture_output=True, timeout=10, env={"PATH": "/usr/bin:/bin"})
                if result.returncode == 0:
                    break
            except (OSError, subprocess.TimeoutExpired):
                continue
        else:
            raise SystemExit("值班通報未確認")
        state["queue"].pop(0)
        save(path, state)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("config", type=Path)
    p.add_argument("sample", type=Path)
    p.add_argument("state", type=Path)
    a = p.parse_args()
    os.umask(0o077)
    c = read_json(a.config)
    require(re.fullmatch("[a-z0-9_-]+/[a-z0-9_-]+", c["scope"]) and c["primary"] != c["fallback"]
            and all(Path(c[k]).is_absolute() for k in ("primary","fallback")), "監測設定")
    with a.state.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = read_json(a.state, 16<<20) if a.state.exists() else dict(scope=c["scope"], signals={}, queue=[])
        require(state["scope"] == c["scope"], "監測範圍")
        now = datetime.now(timezone.utc)
        try:
            sample = read_json(a.sample)
            require(0 <= (now-utc(sample["at"])).total_seconds() < 60 and sample["scope"] == c["scope"], "缺樣")
        except (Exception, SystemExit):
            sample = {}
        sample["https"] = False
        try:
            verify(c["origin"], c["version"], c.get("ca"))
            sample["https"] = True
        except (Exception, SystemExit):
            pass
        advance(state, sample, int(now.timestamp()/60))
        save(a.state, state)
        deliver(state, c, a.state)


if __name__ == "__main__":
    main()
