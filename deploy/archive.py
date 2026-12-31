"""Archive backups, verify a recovery copy, or probe an isolated vault directory."""
import argparse
from contextlib import contextmanager
import errno
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
from uuid import uuid4

from release import require


def check_identity(name, expected):
    require(re.fullmatch(r"pointer-[0-9]{8}T[0-9]{6}Z\.dump", name)
            and re.fullmatch("[0-9a-f]{64}", expected), "副本識別")


@contextmanager
def open_directory(path, *, parent=None):
    if parent is None:
        require(path.resolve() == path, "副本路徑")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def read_file(directory, name):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=directory), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "副本檔案類型")
        yield stream


def create_file(directory, name):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    return os.fdopen(os.open(name, flags, 0o600, dir_fd=directory), "wb")


def sync_file(stream):
    stream.flush()
    os.fsync(stream.fileno())


def checksum_line(name, expected):
    return f"{expected}  {name}\n".encode("ascii")


def archive(source, destination, expected):
    name = source.name
    check_identity(name, expected)
    with open_directory(source.parent) as origin, read_file(origin, name) as src:
        require(hashlib.file_digest(src, "sha256").hexdigest() == expected, "來源摘要")
        src.seek(0)
        with open_directory(destination) as vault:
            try:
                os.stat(name, dir_fd=vault, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), name)
            # Claim the pair via exclusive creation. An empty checksum marks
            # an incomplete transfer. Retained objects are never cleaned up here.
            with create_file(vault, name + ".sha256") as checksum:
                with create_file(vault, name) as out:
                    shutil.copyfileobj(src, out, 1 << 20)
                    sync_file(out)
                with read_file(vault, name) as saved:
                    require(hashlib.file_digest(saved, "sha256").hexdigest() == expected, "異機讀回摘要")
                checksum.write(checksum_line(name, expected))
                sync_file(checksum)
            os.fsync(vault)


def verify(source, expected):
    name = source.name
    check_identity(name, expected)
    line = checksum_line(name, expected)
    with open_directory(source.parent) as directory:
        with read_file(directory, name + ".sha256") as checksum:
            require(checksum.read(len(line) + 1) == line, "讀回校驗檔")
        with read_file(directory, name) as saved:
            require(hashlib.file_digest(saved, "sha256").hexdigest() == expected, "異機讀回摘要")


def probe(destination):
    # The caller supplies a dedicated test namespace with the vault policy.
    # Neither of the two object names can come from a caller or an earlier run.
    run = f"pointer-probe-{uuid4().hex}"
    with open_directory(destination) as parent:
        os.mkdir(run, 0o700, dir_fd=parent)
        print(run, flush=True)
        with open_directory(run, parent=parent) as directory:
            original, replacement = "object", "replacement"
            objects = {original: b"Pointer synthetic retention probe\n",
                       replacement: b"Pointer synthetic replacement\n"}
            for name, contents in objects.items():
                with create_file(directory, name) as stream:
                    stream.write(contents)
                    sync_file(stream)

            def write_existing(flags):
                fd = os.open(original, os.O_WRONLY | os.O_NOFOLLOW | flags, dir_fd=directory)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(b"probe mutation\n")

            for operation, attempt in (
                ("overwrite", lambda: write_existing(0)),
                ("truncate", lambda: write_existing(os.O_TRUNC)),
                ("append", lambda: write_existing(os.O_APPEND)),
                ("replace", lambda: os.replace(replacement, original,
                                               src_dir_fd=directory, dst_dir_fd=directory)),
                ("delete", lambda: os.unlink(original, dir_fd=directory)),
            ):
                try:
                    attempt()
                except OSError as error:
                    if error.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
                        raise SystemExit(f"保存權限檢驗未完成（{operation}）") from None
                    print(f"{operation}: {errno.errorcode[error.errno]}")
                else:
                    raise SystemExit(f"保存權限檢驗失敗（{operation} 獲准）")
            for name, contents in objects.items():
                with read_file(directory, name) as stream:
                    require(stream.read(len(contents) + 1) == contents, "合成物件讀回")
    print("合成物件讀回一致，另查儲存端保留期限")


def main():
    parser = argparse.ArgumentParser(description=__doc__, usage=(
        "%(prog)s SOURCE DESTINATION SHA256 | %(prog)s verify DUMP SHA256 | %(prog)s probe DIRECTORY"))
    parser.add_argument("operands", nargs="+")
    args = parser.parse_args().operands
    os.umask(0o077)
    try:
        match args:
            case ["verify", source, expected]:
                verify(Path(source), expected)
                print(f"{expected}  {Path(source).name}")
            case ["probe", destination]:
                probe(Path(destination))
            case [source, destination, expected] if source != "probe":
                archive(Path(source), Path(destination), expected)
                print("讀回一致，另查保留鎖")
            case _:
                parser.error("expected SOURCE DESTINATION SHA256, verify DUMP SHA256, or probe DIRECTORY")
    except OSError as error:
        reason = errno.errorcode.get(error.errno, "I/O")
        raise SystemExit(f"保存或讀回失敗（{reason}），查核檔案、權限或未完成物件") from None


if __name__ == "__main__":
    main()
