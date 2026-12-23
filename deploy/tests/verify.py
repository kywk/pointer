"""Run only in an isolated source copy below ~/workspace/tests/pointer/<task>/<run>/src."""
import base64
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

DEPLOY = Path(__file__).resolve().parents[1]
WORK = DEPLOY.parents[1]
assert DEPLOY.parent.name == 'src' and WORK.parent.parent == Path.home() / 'workspace/tests/pointer'
assert Path(os.environ['TMPDIR']).resolve() == WORK / 'tmp'
os.chdir(DEPLOY)
os.umask(0o077)
VERSION = 'pointer-' + WORK.name.lower().replace('.', '-')
TLS = WORK / 'docker/tls'
TLS.mkdir(exist_ok=True, parents=True)
assert TLS.resolve() == TLS
os.environ.update(VERSION=VERSION, PGPASSWORD=secrets.token_hex(24), TLS_DIR=str(TLS),
                  BIND_ADDRESS='127.0.0.1', PGSSLMODE='disable', PGPORT='5432')
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1,DNS:issuer',
                '-keyout', TLS / 'site.key', '-out', TLS / 'site.crt'],
               check=True, stderr=subprocess.DEVNULL)
context = ssl.create_default_context(cafile=str(TLS / 'site.crt'))


def run(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=180)
    if result.returncode:
        raise RuntimeError(result.stderr.replace(os.environ['PGPASSWORD'], '[redacted]')[-1200:])
    return result.stdout.strip()


def wait(check):
    deadline = time.monotonic() + 60
    while True:
        try:
            if check():
                return
        except (OSError, URLError, ValueError, RuntimeError):
            pass
        if time.monotonic() > deadline:
            raise TimeoutError(check)
        time.sleep(.5)


def verify(external, split):
    name = ('external' if external else 'bundled') + ('-split' if split else '-all')
    db = 'independent' if external else 'db'
    user = 'fixture' if external else 'pointer'
    project = VERSION + '-' + name + '-' + secrets.token_hex(3)
    data = WORK / 'docker' / project
    assert data.resolve() == data
    data.mkdir()
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = str(s.getsockname()[1])
    url = 'https://127.0.0.1:' + port
    os.environ.update(PGHOST=db, PGUSER=user, PGDATABASE=user, PGDATA_DIR=str(data), HTTPS_PORT=port)
    args = ['docker', 'compose', '-p', project, '-f', 'compose.yaml',
            '-f', 'tests/external.yaml' if external else 'postgres.yaml']
    mode = 'smoke' if external else ('timeout' if split else 'full')
    os.environ.update(PUBLIC_ORIGIN=url, MASTER_KEY=base64.b64encode(secrets.token_bytes(32)).decode(),
                      OIDC_ISSUER='', OIDC_CLIENT_SECRET='', OIDC_CLIENT_ID='',
                      LOGIN_LIMIT='3', SESSION_TTL='2s' if mode == 'timeout' else '10m',
                      REQUIRE_MFA='true' if mode == 'timeout' else 'false')
    if mode == 'full':
        os.environ.update(OIDC_ISSUER='https://issuer:9443', OIDC_CLIENT_ID='pointer',
                          OIDC_CLIENT_SECRET=secrets.token_hex(24))
        args.extend(['-f', 'tests/idp.yaml'])
    if split:
        args.extend(['-f', 'split.yaml'])

    def compose(*command):
        return run(*args, *command)

    def get(path, expected, body):
        try:
            with urlopen(url + path, context=context, timeout=5) as response:
                return response.status == expected and json.load(response) == body
        except HTTPError as exc:
            if exc.code != expected:
                return False
            error = json.load(exc)
            return set(error) == {'code', 'requestId', 'message'} and error['code'] == 'not_ready'

    def check_status(up):
        wait(lambda: get('/health/live', 200, {'status': 'live'}))
        status = 200 if up else 503
        wait(lambda: get('/health/ready', status, {'status': 'ready'}))
        wait(lambda: get('/api/v1/status', status, {'status': 'ready', 'version': VERSION}))
        print(run('node', 'tests/status.mjs', url, VERSION, 'up' if up else 'down'))

    print(name, VERSION, flush=True)
    worker = 'worker' if split else 'api'
    try:
        assert ('db' in compose('config', '--services').splitlines()) != external
        compose('up', '-d', db)
        mount = json.loads(run('docker', 'inspect', '--format', '{{json .Mounts}}', compose('ps', '-q', db)))
        assert len(mount) == 1 and mount[0]['Type'] == 'bind' and mount[0]['Source'] == str(data)
        wait(lambda: 'accepting connections' in compose('exec', '-T', db, 'pg_isready', '-U', user))
        if not split:
            compose('up', '--no-build', '--no-deps', '-d', 'api', 'web')
            check_status(False)
        compose('up', '-d', '--no-build')
        for cid in compose('ps', '-a', '-q').splitlines():
            mounts = json.loads(run('docker', 'inspect', '--format', '{{json .Mounts}}', cid))
            for entry in mounts or []:
                source = Path(entry['Source']).resolve()
                assert entry['Type'] == 'bind' and WORK in source.parents
        migration = compose('logs', 'migrate').lower()
        assert 'successfully applied 2 migrations' in migration
        print('Flyway V1 + V2 applied')
        check_status(True)
        wait(lambda: 'worker heartbeat completed' in compose('logs', worker))
        print('Migration, probes, heartbeat and database mount OK', data.name, flush=True)
        seed = secrets.token_bytes(20)
        admin = dict(name='first', password=secrets.token_hex(24), totp=base64.b32encode(seed).decode())
        for attempt in (0, 1):
            result = subprocess.run([*args, 'exec', '-T', 'api', '/pointer', 'bootstrap'],
                                    input=json.dumps(admin), text=True, capture_output=True, timeout=15)
            assert (result.returncode == 0) == (attempt == 0), 'bootstrap must succeed exactly once'
        address = 'https://' + compose('port', 'issuer', '9443') if mode == 'full' else None
        keys = [secrets.token_hex(32) for _ in range(2)]
        payload = dict(keys=keys, mode=mode, issuer=address, seed=seed.hex(), admin=admin, origin=url)
        subprocess.run(['node', 'tests/identity.mjs'], input=json.dumps(payload), text=True, check=True, timeout=90)
        logs = compose('logs')
        for item in (*keys, admin['totp'], admin['password'], os.environ['MASTER_KEY'], os.environ['OIDC_CLIENT_SECRET']):
            if item and item in logs:
                raise RuntimeError('Sensitive log output')
        if mode == 'full':
            snapshot = compose('exec', '-T', db, 'pg_dump', '--data-only', '-U', user, user)
            for item in (*keys, admin['totp'], admin['password'], os.environ['MASTER_KEY']):
                if item in snapshot or item.encode().hex() in snapshot:
                    raise RuntimeError('Unexpected plaintext in database')
            print('Database and log redaction OK')
        if split:
            assert 'worker started' not in compose('logs', 'api')
            compose('stop', 'worker')
            assert 'worker stopped' in compose('logs', 'worker')
            check_status(True)
            compose('start', 'worker')
            compose('stop', 'api')
            before = compose('logs', 'worker').count('heartbeat completed')
            wait(lambda: compose('logs', 'worker').count('heartbeat completed') > before)
            compose('start', 'api')
            check_status(True)
        else:
            compose('stop', db)
            check_status(False)
            compose('start', db)
            check_status(True)
        compose('stop', worker)
        assert 'worker stopped' in compose('logs', worker)
        print(name, 'PASS', flush=True)
    finally:
        compose('down', '--timeout', '8')


if __name__ == '__main__':
    for image in ('pointer-server', 'pointer-web'):
        print(image, run('docker', 'image', 'inspect', '--format', '{{.Id}}', image + ':' + VERSION))
    for existing in (False, True):
        for separate in (False, True):
            verify(existing, separate)
