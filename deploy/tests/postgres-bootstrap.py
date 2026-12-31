"""Exercise bundled PostgreSQL without building or starting the application."""
import json
import os
from pathlib import Path
import secrets
import subprocess


deploy = Path(__file__).resolve().parents[1]
work = deploy.parents[1]
assert deploy.parent.name == 'src' and work.is_relative_to(Path.home() / 'workspace/tests/pointer')
assert Path(os.environ['TMPDIR']).resolve() == work / 'tmp'
assert not os.getenv('DOCKER_HOST') and not os.getenv('DOCKER_CONTEXT')
endpoint = subprocess.check_output(['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], text=True)
assert endpoint.strip().startswith('unix:///')

os.umask(0o077)
docker = work / 'docker'
backups = docker / 'backups'
tls = docker / 'tls'
for directory in (backups, tls):
    assert directory.resolve() == directory
    directory.mkdir(parents=True)

env = {key: os.environ[key] for key in ('PATH', 'HOME', 'TMPDIR', 'DOCKER_CONFIG') if key in os.environ}
passwords = [secrets.token_hex(16) + "'\\" for _ in range(3)]
env.update(VERSION='db-bootstrap-test', PUBLIC_ORIGIN='https://localhost', MASTER_KEY='unused',
           TLS_DIR=str(tls), BACKUP_DIR=str(backups), PG_SHARED_BUFFERS='32MB', PG_CACHE_SIZE='128MB',
           PGHOST='db', PGPORT='5432', PGDATABASE='pointer-test', PGUSER='pointer-owner',
           APP_PGUSER='pointer-app', BACKUP_PGUSER='pointer-backup',
           PGPASSWORD=passwords[0], APP_PGPASSWORD=passwords[1], BACKUP_PGPASSWORD=passwords[2])
project = 'pointer-bootstrap-' + secrets.token_hex(4)
run_once = ('run', '--rm', '-T', '--pull', 'never')
psql = ('psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1')


def compose(*args, sql=None, fails=False):
    command = ('docker', 'compose', '--env-file', os.devnull, '-p', project,
               '-f', 'compose.yaml', '-f', 'postgres.yaml', *args)
    result = subprocess.run(command, cwd=deploy, env=env, input=sql, text=True,
                            capture_output=True, timeout=90)
    if (result.returncode != 0) != fails:
        output = result.stdout + result.stderr
        for password in passwords:
            output = output.replace(password, '[redacted]')
        raise RuntimeError(f'{args}\n{output}')
    return (result.stdout + result.stderr if fails else result.stdout).strip()


def start_db(name, *overrides):
    data = docker / name
    assert data.resolve() == data
    data.mkdir()
    env['PGDATA_DIR'] = str(data)
    compose(*overrides, 'up', '-d', '--wait', '--wait-timeout', '50', '--pull', 'never', 'db')
    container = compose('ps', '-q', 'db')
    mounts = json.loads(subprocess.check_output(['docker', 'inspect', '--format', '{{json .Mounts}}', container], text=True))
    assert all(mount['Type'] == 'bind' and work in Path(mount['Source']).resolve().parents for mount in mounts)
    assert any(mount['Source'] == str(data) and mount['Destination'] == '/var/lib/postgresql/data' for mount in mounts)


def owner(sql, *, fails=False):
    return compose(*run_once, '--no-deps', '--entrypoint', 'psql', 'restore', *psql[1:], sql=sql, fails=fails)


def local_admin(user, sql):
    return compose('exec', '-T', '-u', 'postgres', 'db', *psql, '-U', user, '-d', env['PGDATABASE'], sql=sql)


def down():
    compose('down', '--volumes', '--timeout', '8')


try:
    start_db('fresh')
    assert local_admin('postgres', """
SELECT rolsuper AND rolpassword IS NULL FROM pg_authid WHERE rolname='postgres';
SELECT count(*)=3 AND bool_and(rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
FROM pg_roles WHERE rolname IN ('pointer-owner','pointer-app','pointer-backup');
SELECT bool_and(auth_method='scram-sha-256') FROM pg_hba_file_rules WHERE type='host';
""") == 't\nt\nt'
    assert owner('SELECT system_identifier FROM pg_control_system();').isdigit()
    assert 'permission denied' in owner('CREATE ROLE forbidden;', fails=True)
    # The V15 drill bypasses roles and newer SQL callbacks.
    compose(*run_once, '--no-deps', '-e', 'FLYWAY_TARGET=15', '-e', 'FLYWAY_SKIP_DEFAULT_CALLBACKS=true', 'migrate')
    assert owner("""
INSERT INTO audit_event(actor,action,target,result) VALUES('fixture','upgrade','1','success') RETURNING actor;
""") == 'fixture'
    compose(*run_once, 'migrate')
    latest = max(int(path.name[1:].split('__')[0]) for path in (deploy.parent / 'db/migrations').glob('V*.sql'))
    # JDBC options must reach the existing callback for both accounts.
    grants = """
SELECT has_column_privilege('pointer-app','audit_event','result','UPDATE')
   AND NOT has_table_privilege('pointer-app','audit_event','DELETE')
   AND has_table_privilege('pointer-backup','audit_event','SELECT')
   AND NOT has_table_privilege('pointer-backup','audit_event','INSERT');
"""
    assert owner('SELECT max(version::int) FROM flyway_schema_history;\n' + grants) == f'{latest}\nt'
    compose(*run_once, '--no-deps', 'backup', 'now')
    dump, = backups.glob('pointer-*.dump')
    down()

    start_db('restored')
    assert 'restored data of' in compose(*run_once, '--no-deps', 'restore', dump.name)
    assert owner("SELECT tableowner=current_user FROM pg_tables WHERE schemaname='public' AND tablename='audit_event';") == 't'
    compose(*run_once, 'migrate')
    assert owner("SELECT actor FROM audit_event WHERE actor='fixture';\n" + grants) == 'fixture\nt'
    down()

    # Reuse a data directory initialized with the old image configuration and no app/backup roles.
    override = work / 'tmp/legacy-postgres.yaml'
    override.write_text('''services:
  db:
    environment: !override
      POSTGRES_USER: ${PGUSER}
      POSTGRES_DB: ${PGDATABASE}
      POSTGRES_PASSWORD: ${PGPASSWORD}
    volumes: !override
      - ${PGDATA_DIR}:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -h 127.0.0.1"]
''')
    start_db('legacy', '-f', str(override))
    local_admin(env['PGUSER'], "CREATE TABLE legacy_marker AS SELECT 'legacy'::text AS value;")
    down()
    compose('up', '-d', '--wait', '--wait-timeout', '50', '--pull', 'never', 'db')
    assert 'APP database account' in compose(*run_once, '--no-deps', 'roles', fails=True)
    assert owner("""
SELECT rolsuper FROM pg_roles WHERE rolname=current_user;
SELECT count(*) FROM pg_roles WHERE rolname IN ('postgres','pointer-app','pointer-backup');
SELECT value FROM legacy_marker;
""") == 't\n0\nlegacy'
    print(f'Bundled PostgreSQL bootstrap, V15 to V{latest}, backup, restore, grants and unchanged legacy roles OK')
finally:
    if 'PGDATA_DIR' in env:
        down()
