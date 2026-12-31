"""Targeted backup and vault regressions using isolated synthetic files."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import errno
import hashlib
from io import StringIO
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
import time
import unittest
from unittest.mock import patch

DEPLOY = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DEPLOY))
import archive

DUMP = "pointer-20000101T000000Z.dump"
SIDECAR = DUMP + ".sha256"
PAYLOAD = b"synthetic dump\n"
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()
CHECKSUM = f"{DIGEST}  {DUMP}\n".encode("ascii")


class IsolatedTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()


class ArchiveTests(IsolatedTest):
    def setUp(self):
        super().setUp()
        self.dump = self.root / DUMP
        self.dump.write_bytes(PAYLOAD)
        self.vault = self.root / "vault"
        self.vault.mkdir()

    def command(self, *args):
        return subprocess.run([sys.executable, "-B", str(DEPLOY / "archive.py"), *args],
                              capture_output=True, text=True, timeout=10)

    def test_concurrent_archives_publish_one_verified_pair(self):
        other = self.root / "other"
        other.mkdir()
        (other / DUMP).write_bytes(b"other synthetic dump\n")
        barrier = Barrier(2, timeout=10)

        def send(source):
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            barrier.wait()
            try:
                archive.archive(source, self.vault, digest)
            except FileExistsError:
                return None
            return digest

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(send, [self.dump, other / DUMP]))
        self.assertEqual(results.count(None), 1)
        archive.verify(self.vault / DUMP, next(digest for digest in results if digest is not None))

    def test_orphan_sidecar_reserves_the_name(self):
        sidecar = self.vault / SIDECAR
        sidecar.symlink_to("unavailable")
        with self.assertRaises(FileExistsError):
            archive.archive(self.dump, self.vault, DIGEST)
        self.assertEqual(list(self.vault.iterdir()), [sidecar])
        self.assertEqual(os.readlink(sidecar), "unavailable")

    def test_bad_copy_never_gets_a_valid_checksum(self):
        with patch.object(archive.shutil, "copyfileobj", side_effect=lambda src, out, size: out.write(b"short")):
            with self.assertRaisesRegex(SystemExit, "異機讀回摘要"):
                archive.archive(self.dump, self.vault, DIGEST)
        self.assertEqual((self.vault / DUMP).read_bytes(), b"short")
        self.assertEqual((self.vault / SIDECAR).read_bytes(), b"")

    def test_recovery_verifies_download_against_trusted_digest(self):
        archived = self.command(str(self.dump), str(self.vault), DIGEST)
        self.assertEqual(archived.returncode, 0, archived.stderr)
        recovery = self.root / "recovery"
        shutil.copytree(self.vault, recovery)
        dump, sidecar = recovery / DUMP, recovery / SIDECAR
        verified = self.command("verify", str(dump), DIGEST)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(verified.stdout.encode("ascii"), CHECKSUM)
        self.assertEqual(list(recovery.iterdir()).count(dump), 1)

        corrupted = b"changed synthetic dump\n"
        other_digest = hashlib.sha256(corrupted).hexdigest()
        for contents, checksum, diagnostic in (
            (PAYLOAD, None, "ENOENT"),
            (PAYLOAD, CHECKSUM + b"\n", "讀回校驗檔"),
            (PAYLOAD, CHECKSUM.replace(DUMP.encode(), b"other.dump"), "讀回校驗檔"),
            (corrupted, CHECKSUM, "異機讀回摘要"),
            (corrupted, f"{other_digest}  {DUMP}\n".encode(), "讀回校驗檔"),
        ):
            with self.subTest(diagnostic=diagnostic, checksum=checksum):
                dump.write_bytes(contents)
                if checksum is None:
                    sidecar.unlink()
                else:
                    sidecar.write_bytes(checksum)
                result = self.command("verify", str(dump), DIGEST)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(diagnostic, result.stderr)
                self.assertEqual(result.stdout, "")
        sidecar.unlink()
        sidecar.symlink_to(self.vault / SIDECAR)
        result = self.command("verify", str(dump), DIGEST)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ELOOP", result.stderr)

    def test_probe_cannot_pass_on_a_writable_directory(self):
        existing = self.vault / "object"
        existing.write_bytes(b"previous synthetic object")
        result = self.command("probe", str(self.vault))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("overwrite", result.stderr)
        created = self.vault / result.stdout.strip()
        self.assertTrue(created.name.startswith("pointer-probe-"))
        self.assertEqual(existing.read_bytes(), b"previous synthetic object")
        self.assertEqual({path.name for path in created.iterdir()}, {"object", "replacement"})

    def test_probe_requires_permission_denials_and_unchanged_readback(self):
        real_open = os.open

        def locked_open(name, flags, *args, **kwargs):
            if name == "object" and flags & os.O_WRONLY and not flags & os.O_CREAT:
                raise PermissionError(errno.EPERM, "fixture denied")
            return real_open(name, flags, *args, **kwargs)

        for error in (OSError(errno.EROFS, "fixture read-only"), FileNotFoundError(errno.ENOENT, "fixture missing")):
            with self.subTest(errno=error.errno), redirect_stdout(StringIO()) as output, \
                 patch.object(archive.os, "open", side_effect=locked_open), \
                 patch.object(archive.os, "replace", side_effect=PermissionError(errno.EACCES, "fixture denied")), \
                 patch.object(archive.os, "unlink", side_effect=error):
                if error.errno == errno.ENOENT:
                    with self.assertRaisesRegex(SystemExit, "未完成.*delete"):
                        archive.probe(self.vault)
                else:
                    archive.probe(self.vault)
                    self.assertEqual(output.getvalue().splitlines()[1:-1],
                                     ["overwrite: EPERM", "truncate: EPERM", "append: EPERM",
                                      "replace: EACCES", "delete: EROFS"])


# Keep database and sync calls inside the fixture. The shell still uses real
# mkdir, ln and file cleanup, so it exercises the filesystem race boundaries.
TOOL = """\
import hashlib
import os
from pathlib import Path
import sys
import time

command = Path(sys.argv[0]).name
args = sys.argv[1:]
root = Path(os.environ["TEST_ROOT"])
if command == "date":
    print("20000101T000000Z")
elif command == "psql":
    query = args[args.index("-c") + 1] if "-c" in args else sys.stdin.read()
    with (root / "sql").open("a") as log:
        log.write(query + "\\n")
    if "INSERT INTO backup_run" in query:
        print(1)
    elif "has_schema_privilege" in query:
        print("t")
    elif "pg_class" in query:
        print(0)
    elif "SELECT to_char" in query:
        print("2000-01-01T00:00:00Z")
elif command == "pg_dump":
    destination = next(arg.removeprefix("--file=") for arg in args if arg.startswith("--file="))
    Path(destination).write_bytes(b"synthetic dump\\n")
    if os.environ.get("PAUSE_DUMP"):
        (root / "staged").touch()
        deadline = time.monotonic() + 15
        while not (root / "resume").exists():
            if time.monotonic() > deadline:
                sys.exit("fixture did not resume")
            time.sleep(0.01)
elif command == "pg_restore":
    assert Path(args[-1]).read_bytes() == b"synthetic dump\\n"
    if args[0] != "--list":
        assert "--single-transaction" in args and "--exit-on-error" in args
        (root / "restored").touch()
elif command == "stat":
    print(Path(args[-1]).stat().st_size)
elif command in ("sha256sum", "cat"):
    if os.environ.get("UNREADABLE"):
        sys.exit(1)
    data = Path(args[-1]).read_bytes()
    if command == "sha256sum":
        print(hashlib.sha256(data).hexdigest(), "", args[-1])
    else:
        sys.stdout.buffer.write(data)
"""


class BackupTests(IsolatedTest):
    def setUp(self):
        super().setUp()
        self.spool = self.root / "spool"
        self.spool.mkdir()
        tools = self.root / "tools"
        tools.mkdir()
        tool = tools / "tool"
        tool.write_text(f"#!{sys.executable}\n" + TOOL)
        tool.chmod(0o700)
        for command in ("date", "psql", "pg_dump", "pg_restore", "stat", "sha256sum", "cat", "sync"):
            (tools / command).symlink_to(tool.name)
        self.env = dict(PATH=f"{tools}:{os.defpath}", TEST_ROOT=str(self.root),
                        TMPDIR=os.environ["TMPDIR"], PGDATABASE="fixture")

    def command(self, *args):
        shell = 'script=$1; shift; cd() { command cd "$TEST_ROOT/spool"; }; . "$script"'
        return ["sh", "-c", shell, "test-backup", str(DEPLOY / "backup.sh"), *args]

    def run_paused(self, during_dump):
        with subprocess.Popen(self.command("now"), env={**self.env, "PAUSE_DUMP": "1"},
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as writer:
            try:
                deadline = time.monotonic() + 10
                while not (self.root / "staged").exists():
                    self.assertIsNone(writer.poll(), "backup stopped before publication")
                    self.assertLess(time.monotonic(), deadline, "backup did not stage a dump")
                    time.sleep(0.01)
                during_dump()
            finally:
                (self.root / "resume").touch()
            output, error = writer.communicate(timeout=15)
            return writer.returncode, output, error

    def test_one_writer_before_database_and_publication(self):
        def competing_backup():
            competitor = subprocess.run(self.command("now"), env=self.env, capture_output=True, timeout=10)
            self.assertNotEqual(competitor.returncode, 0)
            self.assertIn(b"lock unavailable", competitor.stderr)
            self.assertFalse((self.spool / DUMP).exists())
            self.assertFalse((self.spool / SIDECAR).exists())

        status, output, error = self.run_paused(competing_backup)
        self.assertEqual(status, 0, error)
        self.assertEqual(output.strip(), f"backup {DUMP} completed")
        self.assertEqual({path.name for path in self.spool.iterdir()}, {DUMP, SIDECAR})
        self.assertEqual((self.spool / SIDECAR).read_bytes(), CHECKSUM)
        self.assertEqual((self.spool / DUMP).stat().st_mode & 0o077, 0)
        sql = (self.root / "sql").read_text()
        self.assertEqual(sql.count("INSERT INTO backup_run"), 1)
        self.assertEqual(sql.count("state='succeeded'"), 1)

    def test_collision_during_publication_leaves_existing_entry_alone(self):
        occupied = self.spool / DUMP
        status, output, _ = self.run_paused(occupied.mkdir)
        self.assertNotEqual(status, 0)
        self.assertEqual(output, "")
        self.assertEqual(list(occupied.iterdir()), [])
        self.assertEqual((self.spool / SIDECAR).read_bytes(), CHECKSUM)
        self.assertFalse((self.spool / ".backup.lock").exists())
        sql = (self.root / "sql").read_text()
        self.assertNotIn("state='succeeded'", sql)
        self.assertIn("WHERE id=1 AND state='running'", sql)

    def test_restore_uses_existing_interface_and_fails_on_unreadable_pair(self):
        (self.spool / DUMP).write_bytes(PAYLOAD)
        (self.spool / SIDECAR).write_bytes(CHECKSUM)
        command = self.command("restore", DUMP)
        unreadable = subprocess.run(command, env={**self.env, "UNREADABLE": "1"},
                                    capture_output=True, text=True, timeout=10)
        self.assertNotEqual(unreadable.returncode, 0)
        self.assertIn("checksum mismatch", unreadable.stderr)
        self.assertFalse((self.root / "sql").exists())
        restored = subprocess.run(command, env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(restored.returncode, 0, restored.stderr)
        self.assertTrue((self.root / "restored").is_file())
        self.assertIn("restored data of 2000-01-01T00:00:00Z", restored.stdout)


if __name__ == "__main__":
    unittest.main()
