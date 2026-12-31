import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import offline
from offline import release


def rejected(fn):
    try:
        fn()
    except SystemExit:
        return
    raise AssertionError("accepted invalid input")


with TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
    folder = Path(tmp)/"bundle"
    platform, version = "linux/arm64", "test"
    ids = dict.fromkeys(offline.refs(version), "sha256:"+"a"*64)

    def docker(*args):
        if args[1] == "save":
            Path(args[3]).write_bytes(b"fixture")
        return platform+" "+ids[args[-1]]

    with patch.object(offline, "docker", docker), patch("subprocess.run") as run:
        run.return_value.returncode = 0
        def result(cmd, **kwargs):
            from subprocess import CompletedProcess
            data = ((offline.ROOT/cmd[-1].split(":")[1]).read_bytes()
                    if cmd[0] == "git" else ids[cmd[-1]].encode())
            return CompletedProcess(cmd, 0, data)
        run.side_effect = result
        offline.export(folder, version, platform, "b"*40)
    def check():
        return offline.verify(folder, offline.digest(folder/"index.json"), version, platform)
    assert check()["images"] == ids
    extra = folder/"extra"
    extra.touch()
    rejected(check)
    extra.unlink()
    extra.symlink_to(folder/"images.tar")
    rejected(check)
    extra.unlink()
    (folder/"images.tar").write_bytes(b"other")
    rejected(check)
    (folder/"images.tar").unlink()
    rejected(check)
print("Offline checks OK")
