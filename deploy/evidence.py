"""Validate frozen release evidence, without granting approval."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from release import require, read_json, unique
from risk import utc

CASES = {f"R{i:02}" for i in range(1, 12)}
SITES = {"connected", "isolated"}


def _header(index, candidate, production):
    require(type(index) is dict and set(index) == ({"format", "entries", "risk"} if production else {"format", "entries"})
            and type(index["format"]) is int and index["format"] == 1
            and type(index["entries"]) is list and re.fullmatch("[0-9a-f]{64}", candidate), "索引")
    if production:
        require(re.fullmatch("[0-9a-f]{64}", index["risk"]), "掃描收據")


def _row(row, candidate, platform, now, production):
    require(type(row) is dict and set(row) == set("case candidate platform site tool database at actor result expires ref sha256".split())
            and all(type(v) is str and v.strip() and v.lower() != "unknown" for v in row.values())
            and row["candidate"] == candidate and row["platform"] == platform
            and re.fullmatch("[0-9a-f]{64}", row["sha256"])
            and row["result"] in ("pass", "fail", "unverified"), "證據欄位")
    pair = row["site"], row["case"]
    require(pair[0] in SITES and pair[1] in CASES, "案例")
    require(utc(row["at"]) <= now < utc(row["expires"]), "證據時效")
    if production:
        require(row["result"] == "pass", pair[1])
    return pair


def check(index, candidate, platform, production=True):
    _header(index, candidate, production)
    now = datetime.now(timezone.utc)
    seen = set()
    for row in index["entries"]:
        pair = _row(row, candidate, platform, now, production)
        require(pair not in seen, "案例")
        seen.add(pair)
    if production:
        for site in sorted(SITES):
            missing = sorted(case for case in CASES if (site, case) not in seen)
            require(not missing, site+" "+",".join(missing))


# Keep diagnostics independent of all free text in the index.
OWNERS = {
    **dict.fromkeys(("R01", "R03", "R04"), "平台維運、QA"),
    **dict.fromkeys(("R02", "R05", "R06", "R07", "R08"), "整合、身分管理與各端點負責人"),
    "R09": "整合、身分管理與各端點負責人、值班主管、DBA、獨立復原人與效能 QA",
    "R10": "值班主管、DBA、獨立復原人與效能 QA",
    "R11": "儲存庫管理員、資安及發布負責人",
}


@contextmanager
def _directory(parent, parts):
    # Pin every component, including ancestors of the managed root.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags) if parent is None else os.dup(parent)
    try:
        for part in parts:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _file(root, ref):
    parts = ref.split("/")
    if any(not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", part) for part in parts):
        raise ValueError
    with _directory(root, parts[:-1]) as parent:
        if not stat.S_ISREG(os.stat(parts[-1], dir_fd=parent, follow_symlinks=False).st_mode):
            raise ValueError
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not info.st_size:
                raise ValueError
            yield stream


def _issue(directory, row, candidate, platform, now):
    if row is None:
        return "缺列"
    try:
        _row(row, candidate, platform, now, True)
    except (SystemExit, TypeError, ValueError):
        return "索引列無效"
    try:
        with _file(directory, row["ref"]) as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
    except (OSError, ValueError):
        return "原件缺失或不可讀"
    if actual != row["sha256"]:
        return "原件摘要不符"
    return None


def review(root, name, candidate, platform):
    require(root.anchor == "/" and root != Path("/") and ".." not in root.parts, "受管目錄")
    with _directory(None, root.parts[1:]) as directory:
        with _file(directory, name) as stream:
            raw = stream.read(1024 * 1024 + 1)
        require(len(raw) <= 1024 * 1024, "JSON 大小")
        index = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
        _header(index, candidate, True)
        rows = {}
        for row in index["entries"]:
            require(type(row) is dict and row.get("site") in SITES and row.get("case") in CASES, "案例")
            pair = row["site"], row["case"]
            require(pair not in rows, "重複案例")
            rows[pair] = row

        now = datetime.now(timezone.utc)
        issues = []
        for site in sorted(SITES):
            for case in sorted(CASES):
                row = rows.get((site, case))
                reason = _issue(directory, row, candidate, platform, now)
                if reason:
                    issues.append(f"{site} {case} {reason}，補證主責 {OWNERS[case]}")
        require(not issues, "\n".join(issues))
        return hashlib.sha256(raw).hexdigest()


class Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error("參數無效")


if __name__ == "__main__":
    p = Parser(description=__doc__, allow_abbrev=False)
    p.add_argument("index")
    p.add_argument("candidate")
    p.add_argument("platform", choices=["linux/arm64", "linux/amd64"])
    p.add_argument("--originals", type=Path, help="簽署前受管目錄絕對路徑，index 及 ref 均相對於此目錄")
    a = p.parse_args()
    try:
        if a.originals:
            digest = review(a.originals, a.index, a.candidate, a.platform)
            print("雙站 R01–11 原件摘要相符，待人工覆核 evidence=" + digest)
        else:
            check(read_json(Path(a.index)), a.candidate, a.platform)
            print("R01–11 OK")
    except (OSError, TypeError, KeyError, ValueError, AttributeError, RecursionError):
        raise SystemExit("證據無效") from None
