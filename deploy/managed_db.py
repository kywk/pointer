"""Read-only PostgreSQL probes and evidence for the maintenance window."""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

from managed_runtime import check_db_mounts, compose, expected_services, project_containers, timestamp
from release import require, unique

SHA256 = re.compile("[0-9a-f]{64}")
INSTANCE = re.compile("[0-9]+/[0-9]+")

TARGET = """
    'instance', (SELECT system_identifier FROM pg_control_system())::text || '/' || d.oid::text,
    'owner', pg_get_userbyid(d.datdba) = current_user,
    'primary', NOT pg_is_in_recovery(),
    'now', extract(epoch FROM statement_timestamp())
"""
QUIET = """
    'quiet', NOT EXISTS (
        SELECT FROM pg_stat_activity
        WHERE datname = current_database() AND pid <> pg_backend_pid()
        AND backend_type IS DISTINCT FROM 'autovacuum worker'
    ) AND NOT EXISTS (SELECT FROM pg_prepared_xacts WHERE database = current_database())
"""
EMPTY = """
    'empty', NOT EXISTS (
        SELECT FROM pg_namespace
        WHERE nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', 'public')
        AND nspname !~ '^pg_(temp|toast_temp)_[0-9]+$'
    ) AND NOT EXISTS (
        SELECT FROM pg_depend WHERE refclassid = 'pg_namespace'::regclass
        AND refobjid = 'public'::regnamespace
    ) AND NOT EXISTS (SELECT FROM pg_extension WHERE extname <> 'plpgsql')
      AND NOT EXISTS (SELECT FROM pg_largeobject_metadata)
      AND NOT EXISTS (SELECT FROM pg_publication)
      AND NOT EXISTS (SELECT FROM pg_event_trigger)
"""
BACKUP = """
    'backup', (
        SELECT json_build_object('file', file, 'state', state, 'size', size, 'digest', digest,
            'started', extract(epoch FROM started_at), 'finished', extract(epoch FROM finished_at))
        FROM public.backup_run ORDER BY id DESC LIMIT 1
    )
"""
HISTORY = """
    'versions', (SELECT json_agg(version) FROM public.flyway_schema_history WHERE version IS NOT NULL),
    'failed', EXISTS (SELECT FROM public.flyway_schema_history WHERE success IS DISTINCT FROM true)
"""
HEARTBEATS = """
    'workers', (
        SELECT coalesce(json_agg(json_build_object('id', worker_id, 'version', version, 'runs', runs,
            'started', extract(epoch FROM started_at), 'current', last_run BETWEEN started_at AND statement_timestamp())), '[]')
        FROM public.worker_heartbeat
        WHERE stopped_at IS NULL AND last_run >= statement_timestamp() - interval '30 seconds'
    )
"""


def migration_versions(index):
    versions = []
    for path in index["files"]:
        if not path.startswith("db/migrations/") or path == "db/migrations/afterMigrate.sql":
            continue
        match = re.fullmatch(r"db/migrations/V([1-9][0-9]*)__[a-z0-9_]+\.sql", path)
        require(match, "核准遷移白名單")
        versions.append(match[1])
    require(versions and len(versions) == len(set(versions)), "核准遷移版本")
    return sorted(versions, key=int)


def postgres(run, host, env, *fields):
    sql = f"SELECT json_build_object({TARGET}, {', '.join(fields)}) FROM pg_database d WHERE datname=current_database()"
    output = run(*compose(host, env), "run", "--rm", "--no-deps", "--pull", "never", "-T", "--interactive=false",
                 "-e", "PGCONNECT_TIMEOUT=5",
                 "-e", "PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=5000 -c search_path=pg_catalog",
                 "--entrypoint", "psql", "restore", "-XqwAt", "-v", "ON_ERROR_STOP=1", "-c", sql, env=env)
    result = json.loads(output, object_pairs_hook=unique)
    require(result.get("owner") is True and result.get("primary") is True
            and INSTANCE.fullmatch(result["instance"]), "資料庫身分或角色")
    return result


def filesystem(path):
    require(path.is_dir() and path.resolve() == path and os.access(path, os.W_OK | os.X_OK), "儲存目錄")
    space = os.statvfs(path)
    require(space.f_frsize > 0 and space.f_favail > 0 and not (space.f_flag & os.ST_RDONLY), "儲存檔案系統")
    return path.stat().st_dev, space.f_bavail * space.f_frsize


def check_capacity(env, minimum, bundled):
    require(type(minimum) is dict and set(minimum) == {"backup", "database"}
            and all(type(n) is int and n > 0 for n in minimum.values()), "容量門檻")
    device, available = filesystem(Path(env["BACKUP_DIR"]))
    require(available >= minimum["backup"], "備份容量")
    if bundled:
        data = Path(env["PGDATA_DIR"])
        paths = [data]
        wal = data/"pg_wal"
        if wal.exists() or wal.is_symlink():
            paths.append(wal)
        for path in paths:
            db_device, db_available = filesystem(path)
            reserve = minimum["backup"] if db_device == device else 0
            require(db_available >= minimum["database"] + reserve, "資料庫或 WAL 容量")


def check_external_capacity(sample, minimum, instance):
    require(type(sample) is dict and set(sample) == {"instance", "measuredAt", "availableBytes"}
            and sample["instance"] == instance and type(sample["availableBytes"]) is int
            and sample["availableBytes"] >= minimum, "外部資料庫容量")
    age = datetime.now(timezone.utc) - timestamp(sample["measuredAt"])
    require(0 <= age.total_seconds() <= 300, "外部資料庫容量採樣時間")


@contextmanager
def open_backup(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "備份檔案類型")
        os.set_blocking(fd, True)
        yield stream


def check_backup_file(directory, receipt):
    require(type(receipt) is dict and set(receipt) == {"file", "sha256"}
            and re.fullmatch(r"pointer-[0-9]{8}T[0-9]{6}Z\.dump", receipt["file"])
            and SHA256.fullmatch(receipt["sha256"]), "備份憑據")
    path = directory / receipt["file"]
    checksum = f'{receipt["sha256"]}  {path.name}\n'.encode()
    with open_backup(path.with_suffix(".dump.sha256")) as sidecar:
        require(sidecar.read(len(checksum) + 1) == checksum, "備份校驗檔")
    with open_backup(path) as dump:
        before = os.fstat(dump.fileno())
        require(before.st_size > 5 and dump.read(5) == b"PGDMP", "PostgreSQL 備份格式")
        dump.seek(0)
        require(hashlib.file_digest(dump, "sha256").hexdigest() == receipt["sha256"], "備份內容摘要")
        after = path.lstat()
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), "備份檔案異動")
    return before.st_size


def check_backup_run(result, receipt, size, stopped_at):
    row = result["backup"]
    require(type(row) is dict and row.get("state") == "succeeded"
            and row.get("file") == receipt["file"] and row.get("digest") == receipt["sha256"]
            and type(row.get("size")) is int and row["size"] == size
            and type(row.get("started")) in (int, float) and type(row.get("finished")) in (int, float)
            and stopped_at.timestamp() <= row["started"] <= row["finished"] <= result["now"], "停寫後備份紀錄")


def maintenance(run, host, env, index, versions, approval, receipt):
    bundled = host["topology"].startswith("bundled-")
    require(type(receipt) is dict and receipt.get("approval") == approval and receipt.get("closed") is True
            and receipt.get("database") in ("empty", "stopped-backed-up"), "停流憑據")
    empty = receipt["database"] == "empty"
    fields = {"approval", "closed", "database", "minFreeBytes"}
    if not empty:
        fields.update(("stoppedAt", "backup"))
    if not bundled:
        fields.add("externalCapacity")
    require(receipt.keys() == fields, "維護憑據欄位")
    check_capacity(env, receipt["minFreeBytes"], bundled)
    stopped_at = None
    if not empty:
        stopped_at = timestamp(receipt["stoppedAt"])
        require(stopped_at <= datetime.now(timezone.utc), "停寫時間")
        size = check_backup_file(Path(env["BACKUP_DIR"]), receipt["backup"])

    items = project_containers(run, host)
    require(items.keys() <= expected_services(host, index).keys(), "維護服務清單")
    if empty:
        require(items.keys() <= {"db"}, "首次安裝專案需為空")
    for name, item in items.items():
        if name == "db":
            check_db_mounts(item, env["PGDATA_DIR"])
            continue
        require(item["status"] in ("created", "exited"), "仍有服務執行")
        if name != "backup" and item["status"] == "exited":
            require(timestamp(item["finished"]) <= stopped_at, "服務晚於停寫期限停止")

    db = items.get("db")
    if bundled:
        if empty and not any(Path(env["PGDATA_DIR"]).iterdir()) and (db is None or db["status"] == "created"):
            return None
        require(db is not None and db["status"] == "running", "內建 PostgreSQL 預檢")
    fields = (EMPTY,) if empty else (BACKUP, HISTORY)
    result = postgres(run, host, env, QUIET, *fields)
    require(result.get("quiet") is True, "資料庫連線或未決交易")
    if empty:
        require(result.get("empty") is True, "資料庫非空")
    else:
        check_schema(result, versions, upgrading=True)
        check_backup_run(result, receipt["backup"], size, stopped_at)
    if not bundled:
        check_external_capacity(receipt["externalCapacity"], receipt["minFreeBytes"]["database"], result["instance"])
    return result["instance"]


def check_schema(result, versions, upgrading=False):
    actual = result.get("versions")
    require(result.get("failed") is False and type(actual) is list and actual
            and all(type(v) is str for v in actual), "實際遷移紀錄")
    expected = versions[:len(actual)] if upgrading else versions
    require(len(actual) == len(expected) and set(actual) == set(expected), "實際遷移版本")


def check_worker(result, version, started):
    workers = result.get("workers")
    require(type(workers) is list and len(workers) <= 1, "Worker 心跳數")
    if not workers:
        return None
    worker, = workers
    require(worker.get("version") == version and worker.get("current") is True
            and type(worker.get("started")) in (int, float) and worker["started"] >= started.timestamp()
            and type(worker.get("runs")) is int and worker["runs"] >= 1
            and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", worker["id"]), "Worker 心跳身分")
    return worker["id"] if worker["runs"] >= 2 else None


def runtime_database(run, host, env, versions, version, worker_started):
    deadline = time.monotonic() + 20
    started = timestamp(worker_started)
    while True:
        result = postgres(run, host, env, HISTORY, HEARTBEATS)
        check_schema(result, versions)
        worker = check_worker(result, version, started)
        if worker:
            return dict(schema=int(versions[-1]), instance=result["instance"], worker=worker)
        require(time.monotonic() < deadline, "Worker 心跳尚未推進")
        time.sleep(1)
