"""Run only in an isolated source copy below ~/workspace/tests/pointer/<task>/<run>/src."""
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

DEPLOY = Path(__file__).resolve().parents[1]
WORK = DEPLOY.parents[1]
assert DEPLOY.parent.name == 'src' and WORK.parent.parent == Path.home() / 'workspace/tests/pointer'
assert Path(os.environ['TMPDIR']).resolve() == WORK / 'tmp'
os.chdir(DEPLOY)
os.umask(0o077)
RUN_ID = 'pointer-' + WORK.name.lower().replace('.', '-')
VERSION = os.environ.get('VERSION', RUN_ID)
MIGRATIONS = sorted(int(path.name[1:].split('__')[0]) for path in (DEPLOY.parent / 'db/migrations').glob('V*.sql'))
TLS = WORK / 'docker/tls'
TLS.mkdir(exist_ok=True, parents=True)
assert TLS.resolve() == TLS
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
                '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1,DNS:independent,DNS:issuer,DNS:feeds,DNS:mail,DNS:slack,DNS:ai',
                '-keyout', TLS / 'site.key', '-out', TLS / 'site.crt'],
               check=True, stderr=subprocess.DEVNULL)
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=other',
                '-keyout', os.devnull, '-out', TLS / 'other.crt'], check=True, stderr=subprocess.DEVNULL)
# PostgreSQL and the API read the public certificates with their own UIDs.
TLS.chmod(0o755)
for cert in TLS.glob('*.crt'):
    cert.chmod(0o644)
context = ssl.create_default_context(cafile=str(TLS / 'site.crt'))
HOST_USER = f'{os.getuid()}:{os.getgid()}'
BACKUP_USER = WORK / 'tmp/backup-user.json'
if sys.platform == 'linux':
    # Keep 0600 backup files accessible to the host-side restore drill.
    BACKUP_USER.write_text(json.dumps({'services': {service: {'user': HOST_USER} for service in ('backup', 'restore')}}))


def subnets(count):
    """Pick unused /24 prefixes from the benchmark range 198.18.0.0/16."""
    ids = subprocess.check_output(['docker', 'network', 'ls', '-q'], text=True).split()
    # Networks of other projects can disappear meanwhile. The rest is still listed.
    used = subprocess.run(['docker', 'network', 'inspect', '--format', '{{range .IPAM.Config}}{{.Subnet}} {{end}}', *ids],
                          text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout
    if not used.strip():
        raise RuntimeError('Docker networks are not readable')
    free = [prefix for prefix in (f'198.18.{n}' for n in range(256)) if prefix + '.' not in used]
    return secrets.SystemRandom().sample(free, count)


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


def verify(external, split, subnet):
    """Check one deployment. Combinations share only the images, so they run together."""
    name = ('external' if external else 'bundled') + ('-split' if split else '-all')
    report = []

    def say(*parts):
        report.append(' '.join(map(str, parts)))
        print(f'[{name}]', *parts, flush=True)

    db = 'independent' if external else 'db'
    user = 'fixture' if external else 'pointer'
    # An external database has an owner without further rights, and somebody else
    # creates the accounts. Bundled split starts with a V15 owner-only schema.
    owner, upgraded = 'keeper' if external else user, split and not external
    project = RUN_ID + '-' + name + '-' + secrets.token_hex(3)
    data = WORK / 'docker' / project
    feeds, inbox, bundles, backups = (WORK / 'docker' / (project + suffix) for suffix in ('-feeds', '-inbox', '-bundles', '-backups'))
    for folder in (data, feeds, inbox, bundles, backups):
        assert folder.resolve() == folder
        folder.mkdir()
    for folder in (feeds, inbox):
        folder.chmod(0o755)
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = str(s.getsockname()[1])
    url = 'https://127.0.0.1:' + port
    mode = 'smoke' if external else ('timeout' if split else 'full')
    # The split run on an external database reaches sources through a proxy only.
    synthetic, proxied = mode == 'full' or external and split, external
    # The other run on an external database has no way out and lives on bundles.
    isolated = external and not split
    master, password, secret = base64.b64encode(secrets.token_bytes(32)).decode(), secrets.token_hex(24), ''
    accounts = dict(APP_PGUSER='pointer-app', APP_PGPASSWORD=secrets.token_hex(24), BACKUP_PGUSER='pointer-backup', BACKUP_PGPASSWORD=secrets.token_hex(24))
    hidden = [password, *(value for key, value in accounts.items() if key.endswith('PASSWORD'))]
    args = ['docker', 'compose', '-p', project, '-f', 'compose.yaml',
            '-f', 'tests/external.yaml' if external else 'postgres.yaml', '-f', 'tests/networks.yaml']
    if sys.platform == 'linux':
        args.extend(['-f', str(BACKUP_USER)])
    if mode == 'full':
        secret = secrets.token_hex(24)
        args.extend(['-f', 'tests/idp.yaml'])
    if synthetic:
        args.extend(['-f', 'tests/feeds.yaml', '-f', 'tests/receiver.yaml', *(['-f', 'tests/proxy.yaml'] if proxied else [])])
    if isolated:
        args.extend(['-f', 'tests/offline.yaml'])
    if split:
        args.extend(['-f', 'split.yaml'])
    env = os.environ | dict(
        VERSION=VERSION, TLS_DIR=str(TLS), BIND_ADDRESS='127.0.0.1', HTTPS_PORT=port, PUBLIC_ORIGIN=url, MASTER_KEY=master,
        PGHOST=db, PGPORT='5432', PGUSER=owner, PGDATABASE=user, PGPASSWORD=password, PGSSLMODE='disable', PGDATA_DIR=str(data), BACKUP_DIR=str(backups),
        OIDC_ISSUER='https://issuer:9443' if secret else '', OIDC_CLIENT_ID='pointer' if secret else '', OIDC_CLIENT_SECRET=secret,
        LOGIN_LIMIT='3', SESSION_TTL='2s' if mode == 'timeout' else '10m', REQUIRE_MFA='true' if mode == 'timeout' else 'false',
        FEEDS_DIR=str(feeds), INBOX_DIR=str(inbox), BUNDLES_DIR=str(bundles), TEST_USER=HOST_USER, TEST_SUBNET=subnet, SLACK_API_URL='https://slack/api' if synthetic else '',
        SOURCE_INTERNAL_HOSTS='feeds,ai' if synthetic and not proxied else '',
        SOURCE_PROXY='http://proxy:3128' if synthetic and proxied else '') | dict.fromkeys(('APP_PGUSER', 'APP_PGPASSWORD', 'BACKUP_PGUSER', 'BACKUP_PGPASSWORD'), '')
    env |= accounts
    if external:
        args.extend(['-f', 'private-ca.yaml'])
        env.update(PGSSLMODE='verify-full', PG_CA_FILE=str(TLS/'site.crt'))

    def redacted(text):
        for item in hidden:
            text = text.replace(item, '[redacted]')
        return text

    def run(*command, **options):
        result = subprocess.run(command, capture_output=True, text=True, **{'env': env, 'timeout': 180} | options)
        if result.returncode:
            text = redacted(result.stdout + result.stderr)
            raise RuntimeError(f'{name} {" ".join(map(str, command[-3:]))}\n{text[-3000:]}')
        return result.stdout.strip()

    def compose(*command, **options):
        return run(*args, *command, **options)

    # The bundled initdb administrator authenticates via a local peer socket.
    # The owner can migrate and restore, but cannot SET ROLE to app or backup.
    admin_exec = ('exec', '-T', db) if external else ('exec', '-T', '-u', 'postgres', db)
    admin_login = ('-U', user if external else 'postgres', '-d', user)

    def scenario(file, **payload):
        # The nginx worker must be able to read generated feed files and directories.
        for line in run('node', f'tests/{file}.mjs', input=json.dumps(payload), umask=0o022).splitlines():
            say(line)

    def get(path, expected, body, *, origin=url):
        try:
            with urlopen(origin + path, context=context, timeout=5) as response:
                return response.status == expected and json.load(response) == body
        except HTTPError as exc:
            if exc.code != expected:
                return False
            error = json.load(exc)
            return set(error) == {'code', 'requestId', 'message'} and error['code'] == 'not_ready'

    def direct(text, **options):
        return run(*args, *admin_exec, 'psql', '-v', 'ON_ERROR_STOP=1', *admin_login, '-qAt', input=text, **options)

    def check_accounts():
        # The database health check uses the owner on loopback.
        used = set(direct("SELECT DISTINCT usename FROM pg_stat_activity WHERE datname=current_database() AND client_addr NOT IN ('127.0.0.1','::1')").split())
        assert used - {accounts.get('BACKUP_PGUSER')} == {accounts.get('APP_PGUSER', owner)}, used
        for role, statement in (('app', 'UPDATE audit_event SET actor=actor'), ('app', 'DELETE FROM audit_event'), ('app', 'CREATE TABLE x(id int)'),
                                ('app', 'DELETE FROM flyway_schema_history'), ('backup', 'DELETE FROM audit_event'), ('backup', 'UPDATE account SET name=name')):
            try:
                direct(f'SET ROLE "pointer-{role}"; {statement}')
            except RuntimeError as error:
                assert 'permission denied' in str(error), error
            else:
                raise RuntimeError(f'{role} may {statement}')
        # A table of a later migration is covered by its run.
        assert direct("SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind IN ('r','v') AND NOT (has_table_privilege('pointer-app',oid,'SELECT') AND has_table_privilege('pointer-backup',oid,'SELECT'))") == '0'
        say('Separate accounts for owner, service and backup OK')

    def check_status(up):
        wait(lambda: get('/health/live', 200, {'status': 'live'}))
        status = 200 if up else 503
        wait(lambda: get('/health/ready', status, {'status': 'ready'}))
        wait(lambda: get('/api/v1/status', status, {'status': 'ready', 'version': VERSION}))
        say(run('node', 'tests/status.mjs', url, VERSION, 'up' if up else 'down'))

    former = []

    def drill(shared, sql):
        """Lose the database, restore the newest copy elsewhere and measure both goals."""
        nonlocal project
        notes = str(WORK / 'docker' / (name + '-notes.json'))
        given = dict(feeds=str(feeds), inbox=str(inbox), sql=sql, notes=notes, **shared)
        scenario('recovery', stage='prepare', **given)
        file = compose('exec', '-T', 'backup', '/bin/sh', '/backup.sh', 'now').split()[1]
        scenario('recovery', stage='later', **given)
        interrupted = datetime.now(timezone.utc)
        former.append(compose('logs'))
        compose('kill')
        compose('down')
        copy = backups / file
        content = copy.read_bytes()
        project += '-restored'
        args[args.index('-p') + 1] = project
        moved = WORK / 'docker' / project
        moved.mkdir()
        env['PGDATA_DIR'] = str(moved)
        compose('up', '-d', 'db')
        wait(lambda: 'accepting connections' in compose('exec', '-T', 'db', 'pg_isready', '-h', '127.0.0.1', '-U', user))
        restore = ('run', '--rm', '--no-deps', '-T', 'restore', file)
        copy.write_bytes(content[:-1] + bytes([content[-1] ^ 1]))
        fails(*restore)
        copy.write_bytes(content)
        said = compose(*restore)
        fails(*restore)
        # The accounts already exist on the fresh cluster. Reapply object grants.
        compose('run', '--rm', '-T', 'migrate')
        env['MASTER_KEY'] = base64.b64encode(secrets.token_bytes(32)).decode()
        recover = ('run', '--rm', '--no-deps', '-T', 'api', 'recover', '--stopped-at', interrupted.isoformat())
        assert 'MASTER_KEY does not open' in fails(*recover)
        env['MASTER_KEY'] = master
        result = json.loads(compose(*recover))
        assert result['resumed'] >= 1 and result['outdated'] >= 1 and result['held'] >= 1, result
        say('Damaged copy, filled database and wrong master key refused OK')
        compose('up', '-d', '--no-build')
        check_status(True)
        check_accounts()
        scenario('recovery', stage='restored', **given | dict(sql=[*args, *sql[len(args):]]))
        restored = datetime.now(timezone.utc)
        point = datetime.fromisoformat(result['dataAt'].replace('Z', '+00:00'))
        assert point.strftime('%Y-%m-%dT%H:%M:%S') in said
        rpo, rto = (interrupted - point).total_seconds(), (restored - interrupted).total_seconds()
        assert rpo <= 24 * 3600 and rto <= 4 * 3600
        say(f'Restoration drill: data of {point:%H:%M:%S}, interrupted {interrupted:%H:%M:%S}, restored and checked {restored:%H:%M:%S} UTC, RPO {rpo:.0f} s, RTO {rto:.0f} s, copy {len(content) / 1048576:.1f} MiB OK')

    def fails(*command, expected=None, **options):
        result = subprocess.run([*args, *command], capture_output=True, text=True, **{'env': env, 'timeout': 120} | options)
        if not result.returncode:
            raise RuntimeError(f'{command} must fail')
        output = redacted(result.stdout + result.stderr)
        if expected is not None and expected not in output:
            raise RuntimeError(f'{command} must report {expected!r}\n{output[-3000:]}')
        return output

    def check_go_tls(issue, invalid):
        started = datetime.now(timezone.utc).isoformat()
        cid = compose('run', '-d', '--no-deps', '-T', '-p', '127.0.0.1::8080', 'api', 'api', env=invalid)
        try:
            origin = 'http://' + run('docker', 'port', cid, '8080/tcp')
            peer = run('docker', 'inspect', '--format', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', cid)
            wait(lambda: get('/health/live', 200, {'status': 'live'}, origin=origin))
            if not get('/health/ready', 503, {'status': 'ready'}, origin=origin):
                raise RuntimeError(f'Go API must be unready with {issue}')
            # Readiness hides database errors. Require the TLS alert from this container.
            alert = f'client={peer} LOG:  could not accept SSL connection:'
            wait(lambda: any(alert in line and 'alert bad certificate' in line
                             for line in compose('logs', '--since', started, db).splitlines()))
        except TimeoutError as error:
            raise RuntimeError(f'Go API liveness or PostgreSQL certificate alert missing for {issue}') from error
        finally:
            run('docker', 'rm', '-f', cid)

    def check_database_tls(archive):
        one_off = ('run', '--rm', '--no-deps', '-T')
        restore = (*one_off, 'restore', archive)
        restore_env = env | {'PGDATABASE': 'tls_restore'}
        rejected = backups / 'tls-rejected'
        rejected.mkdir()
        wrong_host = 'independent-mismatch'  # Resolves to the same server and is outside its SANs.
        cases = (
            ('wrong CA', {'PG_CA_FILE': str(TLS / 'other.crt')},
             'PKIX path building failed', 'SSL error: certificate verify failed'),
            ('wrong hostname', {'PGHOST': wrong_host},
             f'The hostname {wrong_host} could not be verified', f'does not match host name "{wrong_host}"'),
        )
        direct(f'CREATE DATABASE tls_restore OWNER {owner}')
        try:
            for issue, change, jdbc_error, libpq_error in cases:
                invalid = env | change
                check_go_tls(issue, invalid)
                fails(*one_off, '-e', 'FLYWAY_CONNECT_RETRIES=0', 'migrate', expected=jdbc_error, env=invalid)
                fails(*one_off, 'backup', 'now', expected=libpq_error, env=invalid | {'BACKUP_DIR': str(rejected)})
                fails(*restore, expected=libpq_error, env=restore_env | change)
                say(f'Go API, Flyway, backup and restore rejected {issue} OK')
            rejected.rmdir()  # A rejected backup leaves no file behind.
            assert 'restored data of ' in compose(*restore, env=restore_env)
        finally:
            direct('DROP DATABASE tls_restore')

    worker = 'worker' if split else 'api'
    try:
        assert ('db' in compose('config', '--services').splitlines()) != external
        compose('up', '-d', db)
        mount = json.loads(run('docker', 'inspect', '--format', '{{json .Mounts}}', compose('ps', '-q', db)))
        assert any(m['Type'] == 'bind' and m['Source'] == str(data) for m in mount)
        wait(lambda: 'accepting connections' in compose('exec', '-T', db, 'pg_isready', '-h', '127.0.0.1', '-U', user))
        if external:
            direct(f"CREATE ROLE {owner} LOGIN PASSWORD '{password}'; ALTER DATABASE {user} OWNER TO {owner};" + ''.join(
                f'''CREATE ROLE "{accounts[role + '_PGUSER']}" LOGIN PASSWORD '{accounts[role + '_PGPASSWORD']}';''' for role in ('APP', 'BACKUP')))
        if upgraded:
            # The callback belongs to later versions.
            compose('run', '--rm', '--no-deps', '-T', '-e', 'FLYWAY_TARGET=15', '-e', 'FLYWAY_SKIP_DEFAULT_CALLBACKS=true', 'migrate')
            direct("INSERT INTO audit_event(actor,action,target,result) VALUES('before','upgrade','1','success')")

        if not split:
            compose('up', '--no-build', '--no-deps', '-d', 'api', 'web')
            check_status(False)
        compose('up', '-d', '--no-build')
        for cid in compose('ps', '-a', '-q').splitlines():
            mounts = json.loads(run('docker', 'inspect', '--format', '{{json .Mounts}}', cid))
            for entry in mounts or []:
                source = Path(entry['Source']).resolve()
                assert entry['Type'] == 'bind' and WORK in source.parents
        applied = [version for version in MIGRATIONS if not upgraded or version > 15]
        assert f'successfully applied {len(applied)} migration' in compose('logs', 'migrate').lower()
        say(f'Flyway V{applied[0]} to V{applied[-1]} applied')
        check_status(True)
        if upgraded:
            assert direct("SELECT count(*) FROM audit_event WHERE actor='before'") == '1'
            say('Upgrade from V15 with a single account OK')
        wait(lambda: 'worker heartbeat completed' in compose('logs', worker))
        check_accounts()
        if external:
            assert direct("SELECT bool_and(ssl) FROM pg_stat_ssl JOIN pg_stat_activity USING(pid) WHERE usename='pointer-app'") == 't'
        say('Migration, probes, heartbeat and database mount OK')
        # No copy exists yet, so the schedule takes the last planned one now.
        wait(lambda: ' completed' in compose('logs', 'backup'))
        first = next(backups.glob('pointer-*.dump'))
        assert first.with_name(first.name + '.sha256').read_text().split() == [hashlib.sha256(first.read_bytes()).hexdigest(), first.name]
        assert not list(backups.glob('*.partial')) and first.stat().st_mode & 0o077 == 0
        say('First scheduled backup with checksum OK')
        if external and split:
            # Both external topologies use the same database trust settings.
            check_database_tls(first.name)
        seed = secrets.token_bytes(20)
        admin = dict(name='first', password=secrets.token_hex(24), totp=base64.b32encode(seed).decode())
        for attempt in (0, 1):
            result = subprocess.run([*args, 'exec', '-T', 'api', '/pointer', 'bootstrap'], env=env,
                                    input=json.dumps(admin), text=True, capture_output=True, timeout=15)
            assert (result.returncode == 0) == (attempt == 0), 'bootstrap must succeed exactly once'
        keys = [secrets.token_hex(32) for _ in range(2)]
        shared = dict(seed=seed.hex(), admin=admin, origin=url)
        address = 'https://' + compose('port', 'issuer', '9443') if mode == 'full' else None
        scenario('identity', keys=keys, mode=mode, issuer=address, **shared)
        if synthetic:
            scenario('inventory', **shared)
        sql = [*args, *admin_exec, 'psql', '-v', 'ON_ERROR_STOP=1', *admin_login, '-qAtc']
        judged = dict(feeds=str(feeds), sql=sql, snapshot=str(WORK / f'evidence/{name}-judgements.json'), **shared)
        if isolated:
            scenario('offline', mirror=[*args, 'run', '--rm', '--no-deps', '-T', 'mirror'], bundles=str(bundles), **judged)
            if (bundles / 'signer.key').read_text().splitlines()[1] in compose('logs'):
                raise RuntimeError('Sensitive log output')
        if synthetic:
            scenario('intelligence', feeds=str(feeds), proxied=proxied, sql=sql, **shared)
            scenario('matching', feeds=str(feeds), sql=sql, **shared)
            scenario('deployment', feeds=str(feeds), sql=sql, **shared)
            scenario('alerts', feeds=str(feeds), sql=sql, **shared)
            scenario('notification', feeds=str(feeds), inbox=str(inbox), sql=sql, **shared)
            scenario('reading', feeds=str(feeds), sql=sql, **shared)
            scenario('impact', feeds=str(feeds), sql=sql, **shared)
            scenario('assistant', feeds=str(feeds), inbox=str(inbox), sql=sql, **shared)
            scenario('offline', **judged)
            if mode == 'full':
                drill(shared, sql)
                sql = [*args, *sql[len(args):]]
            scenario('v2', feeds=str(feeds), inbox=str(inbox), sql=sql, **shared)
            if proxied:
                assert {'CONNECT feeds:443', 'CONNECT slack:443', 'CONNECT ai:443'} <= {line.split('| ')[-1] for line in compose('logs', 'proxy').splitlines()}
                say('Sources, Slack and AI reached through the proxy only OK')
        logs = ''.join((*former, compose('logs')))
        # Every synthetic Slack token starts with the same letters, and every AI key too.
        for item in (*keys, *hidden, admin['totp'], admin['password'], master, secret, 'xoxb-', 'aikey-'):
            if item and item in logs:
                raise RuntimeError('Sensitive log output')
        if mode == 'full':
            snapshot = compose(*admin_exec, 'pg_dump', '--data-only', *admin_login)
            for item in (*keys, admin['totp'], admin['password'], master, 'xoxb-', 'aikey-'):
                if item in snapshot or item.encode().hex() in snapshot:
                    raise RuntimeError('Unexpected plaintext in database')
            say('Database and log redaction OK')
        if split:
            assert 'worker started' not in compose('logs', 'api')
            compose('stop', 'worker')
            assert 'worker stopped' in compose('logs', 'worker')
            check_status(True)
            compose('start', 'worker')
            compose('stop', 'api')
            runs = 'SELECT sum(runs) FROM worker_heartbeat'
            before = int(direct(runs))
            wait(lambda: int(direct(runs)) > before)
            compose('start', 'api')
            check_status(True)
        else:
            compose('stop', db)
            check_status(False)
            compose('start', db)
            check_status(True)
        compose('stop', worker)
        assert 'worker stopped' in compose('logs', worker)
        say('PASS')
        return f'## {name}\n' + '\n'.join(report)
    except BaseException:
        (WORK / f'evidence/{name}-failure.log').write_text(redacted(compose('logs', '--no-color')))
        raise
    finally:
        compose('down', '--timeout', '8')


if __name__ == '__main__':
    images = [f"{image} {subprocess.check_output(['docker', 'image', 'inspect', '--format', '{{.Id}}', image + ':' + VERSION], text=True).strip()}"
              for image in ('pointer-server', 'pointer-web')]
    matrix = [(existing, separate) for existing in (False, True) for separate in (False, True)]
    with ThreadPoolExecutor(len(matrix)) as pool:
        runs = [pool.submit(verify, *kind, subnet) for kind, subnet in zip(matrix, subnets(len(matrix)))]
    # Leaving the pool waits for every run, so each one removes its own containers.
    failed = [
        (('external' if existing else 'bundled') + ('-split' if separate else '-all'), r.exception())
        for (existing, separate), r in zip(matrix, runs)
        if r.exception() is not None
    ]
    for topology, exc in failed:
        print(f'FAILED {topology}: {exc}', file=sys.stderr, flush=True)
    results = [r.result() for r in runs]
    ways = {name: (WORK / f'evidence/{name}-judgements.json').read_text() for name in ('bundled-all', 'external-split', 'external-all')}
    if len(set(ways.values())) != 1:
        raise RuntimeError('Connection, proxy and bundle lead to different judgements')
    print('Connection, proxy and bundle lead to the same judgements')
    (WORK / 'evidence/matrix.txt').write_text('\n'.join([VERSION, *images, *results, 'Connection, proxy and bundle lead to the same judgements']) + '\n')
    print('4 of 4 deployments passed')
