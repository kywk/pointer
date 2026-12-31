"""Validate frozen release evidence, without granting approval."""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import re

from release import require, read_json
from risk import utc

CASES = {f"R{i:02}" for i in range(1, 12)}
SITES = {"connected", "isolated"}


def check(index, candidate, platform, production=True):
    require(type(index) is dict and set(index) == ({"format", "entries", "risk"} if production else {"format", "entries"})
            and type(index["format"]) is int and index["format"] == 1
            and type(index["entries"]) is list and re.fullmatch("[0-9a-f]{64}", candidate), "索引")
    if production:
        require(re.fullmatch("[0-9a-f]{64}", index["risk"]), "掃描收據")
    now = datetime.now(timezone.utc)
    seen = set()
    for row in index["entries"]:
        require(set(row) == set("case candidate platform site tool database at actor result expires ref sha256".split())
                and all(type(v) is str and v.strip() and v.lower() != "unknown" for v in row.values())
                and row["candidate"] == candidate and row["platform"] == platform
                and re.fullmatch("[0-9a-f]{64}", row["sha256"])
                and row["result"] in ("pass", "fail", "unverified"), "證據欄位")
        pair = row["site"], row["case"]
        require(pair not in seen and pair[0] in SITES and pair[1] in CASES, "案例")
        require(utc(row["at"]) <= now < utc(row["expires"]), "證據時效")
        if production:
            require(row["result"] == "pass", pair[1])
        seen.add(pair)
    if production:
        for site in sorted(SITES):
            missing = sorted(case for case in CASES if (site, case) not in seen)
            require(not missing, site+" "+",".join(missing))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("index", type=Path)
    p.add_argument("candidate")
    p.add_argument("platform", choices=["linux/arm64", "linux/amd64"])
    a = p.parse_args()
    try:
        check(read_json(a.index), a.candidate, a.platform)
    except (TypeError, KeyError, ValueError, AttributeError):
        raise SystemExit("證據無效") from None
    print("R01–11 OK")
