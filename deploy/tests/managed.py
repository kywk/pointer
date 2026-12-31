import os
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import managed as m


def denied(fn):
    try:
        fn()
    except SystemExit:
        return
    raise AssertionError("expected rejection")


with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
    m.STATE = Path(tmp)
    with m.locked():
        denied(lambda: m.locked().__enter__())

    for db in ("external", "bundled"):
        for mode in ("all", "split"):
            host = dict(project="app", topology=db+"-"+mode)
            index = dict(version="test", images=dict(zip(m.offline.refs("test"), "swpf")))
            data = dict(api='s running 0 ["all"]', web="w running 0 null",
                        migrate="f exited 0 null", backup="p running 0 null")
            if db == "bundled":
                data.update(db="p running 0 null", roles="p exited 0 null")
            if mode == "split":
                data.update(api='s running 0 ["api"]', worker='s running 0 ["worker"]')
            def run(*args):
                return " ".join(data) if args[1]=="ps" else args[-1]+" "+data[args[-1]]
            with patch.object(m, "run", run):
                assert set(m.containers(host,index)) == set(data)
                for name, wrong in (("web","old running 0 null"), ("migrate","f running 0 null"),
                                    ("worker","s running 0 null")):
                    with patch.dict(data, {name:wrong}):
                        denied(lambda: m.containers(host,index))

    state = dict(pending=None, minimum=1, events=[], done={})
    auth = dict(id="a", approval="signed", previous="")
    calls = []
    def apply(*args, **kwargs):
        if "apply" in args:
            calls.append(1)
            raise SystemExit("interrupted")
    def fixture(path):
        if path.name == "manifest.json":
            return dict(sha256="1"*64)
        return dict(approval="signed", closed=True, capacity=True, mounts=True, database="empty")
    with patch.object(m, "authorize", return_value=auth), patch.object(m, "preflight",
            return_value=(host, {}, index, [], [])), patch.object(m, "run", apply), patch.object(m, "read_json", fixture):
        denied(lambda: m.operate(state,"apply"))
        disk = m.offline.read_json(m.STATE/"state.json")
        denied(lambda: m.operate(disk,"apply"))
        assert calls == [1] and disk["pending"]["phase"] == "applying"
        decision = dict(operation=disk["pending"]["operation"], supervisor="test", closed=True,
                        decision="unchanged-compatible", evidence="a"*64)
        with patch.object(m, "read_json", return_value=dict(decision, closed=False)):
            denied(lambda: m.operate(disk, "resolve"))
        with patch.object(m, "read_json", return_value=decision):
            m.operate(disk, "resolve")
        assert disk["pending"] is None and disk["rollback"] == decision["operation"]
        denied(lambda: m.operate(disk, "apply"))
        disk["done"]["a"] = dict(approval="signed", phase="confirmed")
        m.operate(disk, "apply")
        auth["approval"] = "other"
        denied(lambda: m.operate(disk, "apply"))
        assert calls == [1]
print("Host checks OK")
