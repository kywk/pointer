"""Reference load on one deployment. Run from an isolated copy below ~/workspace/tests/pointer/<task>/<run>/src.

usage: load.py up|run|queue|down   (VERSION names the images, MINUTES and USERS shorten a trial)
"""
import base64
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time

DEPLOY = Path(__file__).resolve().parents[2]
WORK = DEPLOY.parents[1]
assert DEPLOY.parent.name == 'src' and WORK.parent.parent == Path.home() / 'workspace/tests/pointer'
os.chdir(DEPLOY)
os.umask(0o077)
VERSION, FILE = os.environ['VERSION'], WORK / 'docker/load.json'
PROJECT = 'pointer-' + WORK.name.lower().replace('.', '-') + '-load'
folders = {name: WORK / 'docker' / ('load-' + name) for name in ('tls', 'data', 'feeds', 'inbox', 'backups')}
args = ['docker', 'compose', '-p', PROJECT, *(part for file in ('compose.yaml', 'postgres.yaml', 'tests/networks.yaml', 'tests/feeds.yaml', 'tests/receiver.yaml', 'tests/load/limits.yaml') for part in ('-f', file))]


def values():
    if FILE.exists():
        return json.loads(FILE.read_text())
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = str(s.getsockname()[1])
    seed = secrets.token_bytes(20)
    made = dict(port=port, master=base64.b64encode(secrets.token_bytes(32)).decode(), password=secrets.token_hex(24), app=secrets.token_hex(24), copy=secrets.token_hex(24), seed=seed.hex(),
                subnet=f'198.18.{secrets.randbelow(256)}', admin=dict(name='first', password=secrets.token_hex(24), totp=base64.b32encode(seed).decode()))
    FILE.parent.mkdir(exist_ok=True)
    FILE.write_text(json.dumps(made))
    return made


v = values()
origin = 'https://127.0.0.1:' + v['port']
env = os.environ | dict(
    VERSION=VERSION, TLS_DIR=str(folders['tls']), HTTPS_PORT=v['port'], PUBLIC_ORIGIN=origin, MASTER_KEY=v['master'], PGPASSWORD=v['password'],
    PGHOST='db', PGPORT='5432', PGUSER='pointer', PGDATABASE='pointer', APP_PGUSER='pointer-app', APP_PGPASSWORD=v['app'], BACKUP_PGUSER='pointer-backup', BACKUP_PGPASSWORD=v['copy'], PGSSLMODE='disable', BIND_ADDRESS='127.0.0.1',
    PGDATA_DIR=str(folders['data']), BACKUP_DIR=str(folders['backups']), FEEDS_DIR=str(folders['feeds']), INBOX_DIR=str(folders['inbox']), SESSION_TTL='24h',
    TEST_SUBNET=v['subnet'], SLACK_API_URL='https://slack/api', SOURCE_INTERNAL_HOSTS='feeds,ai', SOURCE_PROXY='')
# Isolated station only. ALTER SYSTEM and activity sampling use peer over the DB socket.
sql = [*args, 'exec', '-T', '-u', 'postgres', 'db', 'psql', '-U', 'postgres',
       '-h', '/var/run/postgresql', '-v', 'ON_ERROR_STOP=1', '-d', 'pointer', '-qAt']


def run(*command, **options):
    return subprocess.run(command, env=env, check=True, text=True, **options)


def query(text):
    return run(*sql, '-c', text, stdout=subprocess.PIPE).stdout.strip()


def script(name):
    run(*sql, '-f', '-', input=(DEPLOY / 'tests/load' / name).read_text())


def scenario(stage, **more):
    subprocess.run(['node', 'tests/load/load.mjs'], env=env, check=True, text=True, input=json.dumps(dict(
        stage=stage, admin=v['admin'], seed=v['seed'], origin=origin, feeds=str(folders['feeds']), inbox=str(folders['inbox']), sql=[*sql, '-c'],
        ca=(folders['tls'] / 'site.crt').read_text(), **more)))


def up():
    for name, folder in folders.items():
        folder.mkdir()
    for name in ('feeds', 'inbox'):
        folders[name].chmod(0o755)
    tls = folders['tls']
    run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '3', '-subj', '/CN=localhost', '-addext',
        'subjectAltName=DNS:localhost,IP:127.0.0.1,DNS:feeds,DNS:mail,DNS:slack', '-keyout', tls / 'site.key', '-out', tls / 'site.crt', stderr=subprocess.DEVNULL)
    # Return proxy timing only in the isolated load deployment.
    config = (DEPLOY.parent / 'apps/web/nginx.conf').read_text()
    (tls / 'load.conf').write_text(config.replace('server_tokens off;', '''server_tokens off;
    add_header X-Load-Time "$msec $request_time $upstream_header_time" always;'''))
    services = ['db', 'migrate', 'api', 'web', 'feeds', 'mail', 'slack']
    run(*args, 'up', '-d', '--no-build', *services)
    while subprocess.run([*args, 'exec', '-T', 'api', '/pointer', 'bootstrap'], env=env, text=True, input=json.dumps(v['admin']), stderr=subprocess.DEVNULL).returncode:
        time.sleep(1)
    run(*args, 'stop', 'api')
    begin = time.monotonic()
    script('seed.sql')
    print(f'Reference data written in {time.monotonic() - begin:.0f} s', flush=True)
    run(*args, 'start', 'api')
    begin = time.monotonic()
    while query("SELECT count(*) FROM job WHERE state IN ('queued','running')") != '0':
        time.sleep(5)
    assert query("SELECT count(*) FROM job WHERE state='failed'") == '0'
    print(f'1,000 inventories compared in {time.monotonic() - begin:.0f} s', flush=True)
    script('settle.sql')
    scenario('prepare')


def load():
    (WORK / 'evidence').mkdir(exist_ok=True)
    evidence = WORK / 'evidence'
    since = str(int(time.time()))
    # Keep one psql connection open. Never record query text or job payloads.
    query("ALTER SYSTEM SET log_autovacuum_min_duration = 0")
    query("SELECT pg_reload_conf()")
    targets = run(*args, 'ps', '-q', 'db', 'api', 'web', stdout=subprocess.PIPE).stdout.split()
    info = json.loads(run('docker', 'info', '--format', '{{json .}}', stdout=subprocess.PIPE).stdout)
    images = {name: run('docker', 'image', 'inspect', '--format', '{{.Id}}', f'pointer-{name}:{VERSION}', stdout=subprocess.PIPE).stdout.strip() for name in ('server', 'web')}
    print(f"Host {info['OperatingSystem']} {info['Architecture']}, {info['NCPU']} CPUs, 8 of them for the application and PostgreSQL, {info['MemTotal'] / 2**30:.1f} GiB, images {images}", flush=True)
    with (evidence / 'load-db.jsonl').open('w') as db, (evidence / 'load-stats.txt').open('w') as stats, (evidence / 'load-host.txt').open('w') as host:
        watch = subprocess.Popen([*sql, '-f', '-'], env=env, stdin=subprocess.PIPE, stdout=db, text=True)
        watch.stdin.write(r"""
SELECT json_build_object('at',clock_timestamp(),'activity',(
 SELECT jsonb_agg(a) FROM (
 SELECT backend_type,wait_event_type,wait_event,count(*),min(query_start) AS oldest
 FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND (state='active' OR backend_type='autovacuum worker')
 GROUP BY 1,2,3) a),
 'jobs',(SELECT json_agg(kind) FROM job WHERE state='running'),
 'checkpoints',(SELECT num_timed+num_requested FROM pg_stat_checkpointer))
\watch 0.5
""")
        watch.stdin.close()
        containers = subprocess.Popen(['sh', '-c', 'while :; do date -u +%FT%TZ; docker stats --no-stream --format "{{.Name}} {{.CPUPerc}} {{.MemUsage}} {{.BlockIO}}" "$@"; sleep 2; done', 'stats', *targets], stdout=stats)
        # macOS iostat gives CPU idle and disk throughput for each interval.
        print(time.time(), file=host, flush=True)
        machine = subprocess.Popen(['iostat', '-w', '1'], stdout=host)
        try:
            scenario('run', remote=os.environ.get('LOAD_SSH'), minutes=float(os.environ.get('MINUTES', '30')), users=int(os.environ.get('USERS', '50')), report=str(evidence / 'load.json'))
            assert all(p.poll() is None for p in (watch, containers, machine)), 'load monitor stopped'
        finally:
            for proc in (watch, containers, machine):
                proc.terminate()
                proc.wait()
            logs = run(*args, 'logs', '--since', time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(int(since))), '--timestamps', 'db', stdout=subprocess.PIPE).stdout
            (evidence / 'load-maintenance.txt').write_text(''.join(line for line in logs.splitlines(True)
                if any(event in line for event in ('checkpoint starting', 'checkpoint complete', 'automatic vacuum', 'automatic analyze'))))
            (evidence / 'load-jobs.txt').write_text(query(f"SELECT kind,state,started_at,finished_at FROM job WHERE finished_at>=to_timestamp({since}) ORDER BY started_at"))


def queue():
    # Run separately, after the reference load or on its own deployment.
    scenario('queue', report=str(WORK / 'evidence/queue.json'))


def down():
    run(*args, 'down', '--timeout', '8')


dict(up=up, run=load, queue=queue, down=down)[sys.argv[1]]()
