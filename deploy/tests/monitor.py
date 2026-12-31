from pathlib import Path
from tempfile import TemporaryDirectory
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from monitor import advance, deliver

ok = dict(https=True, heartbeatSeconds=1, missedPeriods=0, firstSeconds=10, oldestSeconds=0,
          retries=0, unknown=0, copyHours=10, readable=True, locked=True, freePercent=50, tlsDays=90)
state = dict(scope="sit/test", signals={}, queue=[])
advance(state, ok, 1)
bad = dict(ok, heartbeatSeconds=300, copyHours=18, firstSeconds=61, tlsDays=30, freePercent=19, marker="private")
advance(state, bad, 2)
assert len(state["queue"]) == 4
advance(state, bad, 3)
advance(state, bad, 4)
assert len(state["queue"]) == 5
advance(state, dict(bad, copyHours=24), 5)
assert state["queue"][-1]["level"] == "critical"
advance(state, ok, 6)
assert len(state["queue"]) == 6
advance(state, ok, 7)
assert len(state["queue"]) == 11 and "private" not in str(state)
advance(state, ok, 10)
assert len([e for e in state["queue"] if e["level"] == "unknown"]) == 10
with TemporaryDirectory() as tmp:
    path = Path(tmp)/"state"
    try:
        deliver(state, dict(primary="/usr/bin/false", fallback="/usr/bin/false"), path)
    except SystemExit:
        pass
    assert state["queue"]
    deliver(state, dict(primary="/usr/bin/false", fallback="/usr/bin/true"), path)
    assert not state["queue"]
print("Monitoring checks OK")

from archive import archive
from offline import digest
with TemporaryDirectory() as tmp:
    source = Path(tmp)/"pointer-20261231T000000Z.dump"
    source.write_bytes(b"first copy")
    vault = Path(tmp)/"vault"
    vault.mkdir()
    expected = digest(source)
    archive(source, vault, expected)
    source.write_bytes(b"changed")
    for checksum, failure in ((expected, SystemExit), (digest(source), FileExistsError)):
        try:
            archive(source, vault, checksum)
        except failure:
            continue
        raise AssertionError("overwrote archive")
    assert digest(vault/source.name) == expected
print("Archive checks OK")
