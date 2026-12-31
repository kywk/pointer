"""Read restricted monitoring exports, or sample disk capacity on the monitored host."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import socket
import ssl
from urllib.parse import urlsplit

from release import read_json, require
from risk import utc

SAMPLE_PATHS = ("diskSample", "vaultCopySample", "vaultLockSample")


def valid_scope(scope):
    return isinstance(scope, str) and re.fullmatch(r"[a-z0-9_-]+/[a-z0-9_-]+", scope)


def scoped_record(path, scope):
    if path is None:
        return {}
    try:
        record = read_json(Path(path), 16 << 10)
    except SystemExit:
        return {}
    return record if isinstance(record, dict) and record.get("scope") == scope else {}


def fresh_record(path, scope, now):
    record = scoped_record(path, scope)
    try:
        at = utc(record["at"])
    except (KeyError, TypeError, ValueError, SystemExit):
        return {}
    return record if 0 <= (now - at).total_seconds() < 60 else {}


def disk_free(mounts):
    percentages = []
    for mount in mounts:
        try:
            if not mount.is_absolute() or not os.path.ismount(mount):
                return None
            disk = os.statvfs(mount)
        except OSError:
            return None
        if disk.f_blocks <= 0 or not 0 <= disk.f_bavail <= disk.f_blocks:
            return None
        percentages.append(100 * disk.f_bavail / disk.f_blocks)
    return min(percentages, default=None)


def tls_days(origin, ca, now):
    try:
        url = urlsplit(origin)
        require(url.scheme == "https" and url.hostname and url.username is None
                and not (url.path or url.query or url.fragment) and url.port != 0, "HTTPS 來源")
        context = ssl.create_default_context(cafile=ca)
        context.hostname_checks_common_name = False
        with socket.create_connection((url.hostname, url.port or 443), timeout=5) as conn:
            with context.wrap_socket(conn, server_hostname=url.hostname) as peer:
                expires = ssl.cert_time_to_seconds(peer.getpeercert()["notAfter"])
    except (KeyError, OSError, TypeError, ValueError, SystemExit):
        return None
    seconds = expires - now.timestamp()
    return seconds / 86400 if seconds >= 0 else None


def vault_hours(config, now):
    scope = config["scope"]
    copy = fresh_record(config.get("vaultCopySample"), scope, now)
    lock = fresh_record(config.get("vaultLockSample"), scope, now)
    identity = copy.get("object")
    if (not isinstance(identity, str) or not identity.strip() or lock.get("object") != identity
            or copy.get("readable") is not True or lock.get("locked") is not True):
        return None
    try:
        completed = utc(copy["completedAt"])
        verified = utc(copy["verifiedAt"])
        until = utc(lock["retainUntil"])
        if not (completed <= verified <= utc(copy["at"]) and completed <= utc(lock["at"]) and now < until):
            return None
    except (KeyError, TypeError, ValueError, SystemExit):
        return None
    if (until - completed).total_seconds() / 86400 < config.get("vaultRetentionDays", 30):
        return None
    return (now - completed).total_seconds() / 3600


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scope")
    parser.add_argument("mount", type=Path, nargs="+")
    args = parser.parse_args()
    require(valid_scope(args.scope), "採樣範圍")
    free = disk_free(args.mount)
    at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    print(json.dumps(dict(scope=args.scope, at=at, freePercent=free)))


if __name__ == "__main__":
    main()
