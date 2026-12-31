"""Run on the independent archive host against a retention-locked destination."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil

from release import require


def archive(source, destination, expected):
    require(re.fullmatch(r"pointer-[0-9]{8}T[0-9]{6}Z\.dump", source.name)
            and re.fullmatch("[0-9a-f]{64}", expected), "副本識別")
    require(source.is_file() and source.resolve() == source and destination.is_dir()
            and destination.resolve() == destination, "副本路徑")
    target = destination/source.name
    # Never replace or delete an existing object, even after a failed transfer.
    with source.open("rb") as src:
        require(hashlib.file_digest(src, "sha256").hexdigest() == expected, "來源摘要")
        src.seek(0)
        with target.open("xb") as out:
            shutil.copyfileobj(src, out, 1<<20)
            out.flush()
            os.fsync(out.fileno())
    with target.open("rb") as saved:
        require(hashlib.file_digest(saved, "sha256").hexdigest() == expected, "異機讀回摘要")
    with (destination/(target.name+".sha256")).open("x") as out:
        out.write(f"{expected}  {target.name}\n")
        out.flush()
        os.fsync(out.fileno())
    fd = os.open(destination, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    p.add_argument("destination", type=Path)
    p.add_argument("sha256")
    a = p.parse_args()
    os.umask(0o077)
    try:
        archive(a.source, a.destination, a.sha256)
    except OSError:
        raise SystemExit("異機封存失敗，查核未完成物件或同名副本") from None
    print("讀回一致，另查保留鎖")
