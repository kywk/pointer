"""Run one independent monitoring round, or watch its heartbeat on another host."""
import argparse
from datetime import datetime, timezone
import fcntl
from http.client import HTTPException
import json
import math
import os
from pathlib import Path
import subprocess
import tempfile
import uuid

from monitor_samples import SAMPLE_PATHS, fresh_record, scoped_record, tls_days, valid_scope, vault_hours
from release import read_json, require
from verify import verify

APP_METRICS = ("heartbeatSeconds", "missedPeriods", "firstSeconds", "oldestSeconds", "retries", "unknown")


def collect(config, path, now):
    raw = fresh_record(path, config["scope"], now)
    sample = {key: raw.get(key) for key in APP_METRICS}
    sample["freePercent"] = fresh_record(config.get("diskSample"), config["scope"], now).get("freePercent")
    sample["copyHours"] = vault_hours(config, now)
    origin, ca = config.get("origin", ""), config.get("ca")
    sample["tlsDays"] = tls_days(origin, ca, now)
    try:
        verify(origin, config.get("version"), ca)
    except (OSError, TypeError, ValueError, HTTPException, RecursionError, SystemExit):
        sample["https"] = False
    else:
        sample["https"] = True
    return sample


def levels(sample):
    def metric(key, evaluate):
        value = sample.get(key)
        if type(value) not in (int, float) or value < 0 or (type(value) is float and not math.isfinite(value)):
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
        "vault": metric("copyHours", lambda n: "critical" if n >= 24 else "warning" if n >= 18 else "ok"),
        "disk": metric("freePercent", lambda n: low(20, 10)(n) if n <= 100 else "unknown"),
        "tls": metric("tlsDays", lambda n: "critical" if n <= 7 else "warning" if n <= 30 else "ok"),
    }


def record_levels(state, observed, minute):
    for key, level in observed.items():
        row = state["signals"].setdefault(key, dict(sent="ok", last=None, count=0))
        row["count"] = row["count"] + 1 if row["last"] == level else 1
        row["last"] = level
        if row["sent"] == level:
            continue
        if row["count"] < 2 and (level in ("ok", "unknown") or key == "worker"):
            continue
        row["sent"] = level
        state["queue"].append(dict(scope=state["scope"], signal=key, level=level,
                                   minute=minute, id=uuid.uuid4().hex))


def advance(state, observed, minute):
    previous = state.get("minute", -1)
    require(previous <= minute, "監測時鐘")
    if previous == minute:
        return
    if previous >= 0 and minute > previous + 1:
        missing_levels = dict.fromkeys(observed, "unknown")
        for missing in range(previous + 1, min(previous + 3, minute)):
            record_levels(state, missing_levels, missing)
    record_levels(state, observed, minute)
    state["minute"] = minute


def save(path, state):
    out = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with out:
            out.write(json.dumps(state).encode())
            out.flush()
            os.fsync(out.fileno())
        os.replace(out.name, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(out.name).unlink(missing_ok=True)


def send(command, event):
    try:
        result = subprocess.run([command], input=json.dumps(event).encode(),
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=10, env={"PATH": "/usr/bin:/bin"})
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def deliver(state, config, path):
    while state["queue"]:
        event = state["queue"][0]
        independent = event["level"] == "critical" or event["signal"] == "monitor"
        channels = ("fallback",) if independent else ("primary", "fallback")
        if not any(send(config[channel], event) for channel in channels):
            raise SystemExit("值班通報未確認")
        state["queue"].pop(0)
        save(path, state)


def heartbeat(scope, minute):
    return dict(scope=scope, signal="monitor", minute=minute, id=f"{scope}/monitor/{minute}")


def watch(state, path, minute):
    pulse = scoped_record(path, state["scope"])
    seen = pulse.get("minute")
    if (type(seen) is int and 0 <= minute - seen <= 1 and seen > state.get("heartbeatMinute", -1)
            and pulse == heartbeat(state["scope"], seen)):
        state["heartbeatMinute"] = seen
        return {"monitor": "ok"}
    return {"monitor": "unknown"}


def config_for(path, watchdog):
    config = read_json(path)
    require(isinstance(config, dict) and valid_scope(config.get("scope")), "監測範圍")
    required = ("fallback",) if watchdog else ("primary", "fallback")
    optional = () if watchdog else (*SAMPLE_PATHS, "heartbeat")
    paths = (*required, *(key for key in optional if config.get(key) is not None))
    require(all(isinstance(config.get(key), str) and Path(config[key]).is_absolute() for key in paths), "監測路徑")
    if not watchdog:
        days = config.get("vaultRetentionDays", 30)
        require(config["primary"] != config["fallback"] and type(days) is int and days > 0
                and all(isinstance(config.get(key, ""), str) for key in ("origin", "version")), "監測設定")
    return config


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("config", type=Path)
    p.add_argument("sample", type=Path)
    p.add_argument("state", type=Path)
    p.add_argument("--watchdog", action="store_true", help="check the last heartbeat on an independent host")
    a = p.parse_args()
    os.umask(0o077)
    config = config_for(a.config, a.watchdog)
    lock_path = a.state.with_suffix(".lock")
    require(lock_path != a.state, "監測狀態路徑")
    with lock_path.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("監測程序忙碌") from None
        mode = "watchdog" if a.watchdog else "monitor"
        state = dict(scope=config["scope"], mode=mode, signals={}, queue=[])
        if a.state.exists():
            state = read_json(a.state, 16 << 20)
        require(isinstance(state, dict) and state.get("scope") == config["scope"]
                and state.get("mode", "monitor") == mode, "監測範圍或模式")
        now = datetime.now(timezone.utc)
        minute = int(now.timestamp() // 60)
        previous = state.get("minute", -1)
        require(previous <= minute, "監測時鐘")
        if previous < minute:
            observed = watch(state, a.sample, minute) if a.watchdog else levels(collect(config, a.sample, now))
            advance(state, observed, minute)
            save(a.state, state)
        deliver(state, config, a.state)
        if not a.watchdog and config.get("heartbeat") is not None:
            require(send(config["heartbeat"], heartbeat(state["scope"], minute)), "監測心跳未確認")


if __name__ == "__main__":
    main()
