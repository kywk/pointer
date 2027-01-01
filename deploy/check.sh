#!/usr/bin/env bash
# Usage: bash deploy/check.sh <task>, for example T03 or M6-load. Runs on the local Docker
# host in an isolated copy. A failed run stays available for review.
# LOAD=1 adds the reference load with the same images, about 50 minutes more.
# POINTER_PR_CHECKS=1 adds release and Vue tests on the hosted runner and discards the run.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
export TASK="${1:?usage: bash deploy/check.sh <task>}"
[[ "$TASK" =~ ^[TM][0-9]{1,2}(-[a-z0-9]+)*$ ]] || { echo "Task must look like T03 or M6-load" >&2; exit 1; }
pr_checks=${POINTER_PR_CHECKS:-0}
base="$HOME/workspace/tests/pointer/$TASK"
mkdir -p "$base"
test "$(realpath "$base")" = "$base"
case "$(docker context inspect --format '{{.Endpoints.docker.Host}}')" in
  unix://*) ;;
  *) echo "Local Docker socket required" >&2; exit 1 ;;
esac
test -z "${DOCKER_HOST:-}"
w=$(mktemp -d "$base/$(date +%Y%m%d).XXXXXX")
export RUN_ID="pointer-$(basename "$w" | tr '.' '-' | tr '[:upper:]' '[:lower:]')"

cleanup_pr() {
  local status=$1 ids mounts image
  cd "$base"
  ids=$(docker ps -aq --filter "name=^/$RUN_ID-")
  if [[ -n "$ids" ]]; then xargs docker rm -fv <<< "$ids" >/dev/null; fi
  ids=$(docker network ls -q --filter "name=^$RUN_ID-")
  if [[ -n "$ids" ]]; then xargs docker network rm <<< "$ids" >/dev/null; fi
  if [[ -z "${PRELOADED_MANIFEST:-}" ]]; then
    for image in "pointer-server:$RUN_ID" "pointer-web:$RUN_ID"; do
      if docker image inspect "$image" >/dev/null 2>&1; then docker image rm "$image" >/dev/null; fi
    done
  fi
  ids=$(docker ps -aq)
  if [[ -n "$ids" ]]; then
    mounts=$(xargs docker inspect --format '{{range .Mounts}}{{println .Source}}{{end}}' <<< "$ids")
    if grep -Fxq "$w" <<< "$mounts" || grep -Fq "$w/" <<< "$mounts"; then
      echo "Test directory is still mounted" >&2
      return 1
    fi
  fi
  test "$(realpath "$w")" = "$w"
  # PostgreSQL owns its data directories on the Linux Docker host.
  sudo -n rm -rf -- "$w"
  return "$status"
}

if [[ "$pr_checks" == 1 ]]; then
  trap 'cleanup_pr "$?"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  export CHROME_CHANNEL=chromium PLAYWRIGHT_BROWSERS_PATH="$w/cache/playwright"
  export DOCKER_CONFIG="$w/cache/docker" XDG_CONFIG_HOME="$w/cache/config"
  export PG_SHARED_BUFFERS=128MB PG_CACHE_SIZE=256MB
fi
echo "Test directory $w"
mkdir "$w"/{src,tmp,docker,cache,evidence}
if [[ "$pr_checks" != 1 ]]; then
  printf 'Pointer %s %s，測試執行中或中斷，先查核該批容器與掛載，再評估清理。\n' "$TASK" "$(date +%F)" > "$w/KEEP.md"
fi
unset GOROOT
export TMPDIR="$w/tmp" npm_config_cache="$w/cache/npm" XDG_CACHE_HOME="$w/cache"
export GOTELEMETRY=off GOENV=off
export GOCACHE="$w/cache/build" GOPATH="$w/cache/go" GOMODCACHE="$w/cache/go/pkg/mod" GOTOOLCHAIN=auto
if [[ -n "${PRELOADED_MANIFEST:-}" ]]; then
  : "${VERSION:?set preloaded version}"
  test -f "$PRELOADED_MANIFEST"
  PRELOADED_MANIFEST=$(realpath "$PRELOADED_MANIFEST")
else
  export VERSION="$RUN_ID"
fi
export TLS_DIR="$w/docker/tls" BACKUP_DIR="$w/docker" PGPASSWORD="$(openssl rand -hex 24)"
export APP_PGUSER=unit-app APP_PGPASSWORD="$(openssl rand -hex 24)"
export BACKUP_PGUSER=unit-backup BACKUP_PGPASSWORD="$(openssl rand -hex 24)"
export MASTER_KEY="$(openssl rand -base64 32)" PUBLIC_ORIGIN=https://localhost:8443
mkdir "$TLS_DIR"
# Non-root containers read mounted migrations and fixtures. The run directory is private.
rsync -rltp --chmod=a+rX --exclude=.git --exclude=/local/ --exclude=node_modules --exclude=dist --exclude=.env ./ "$w/src/"
cd "$w/src"

server_tests() {
  local db="$RUN_ID-unit"
  local postgres=postgres:17.12-alpine3.25@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325
  mkdir "$w/docker/unit"
  # The admin migrates and clones the template. The tests connect as the app.
  cat > "$w/docker/unit-roles.sql" <<'SQL'
\getenv app APP_PGUSER
\getenv app_password APP_PGPASSWORD
\getenv backup BACKUP_PGUSER
\getenv backup_password BACKUP_PGPASSWORD
SET log_statement = 'none';
SET log_min_error_statement = 'panic';
CREATE ROLE :"app" LOGIN PASSWORD :'app_password';
CREATE ROLE :"backup" LOGIN PASSWORD :'backup_password';
SQL
  chmod 644 "$w/docker/unit-roles.sql"
  POSTGRES_PASSWORD="$PGPASSWORD" docker run -d --name "$db" -e POSTGRES_USER=unit -e POSTGRES_PASSWORD \
    -e APP_PGUSER -e APP_PGPASSWORD -e BACKUP_PGUSER -e BACKUP_PGPASSWORD -p 127.0.0.1::5432 \
    -v "$w/docker/unit:/var/lib/postgresql/data" \
    -v "$w/docker/unit-roles.sql:/docker-entrypoint-initdb.d/10-unit-roles.sql:ro" "$postgres"
  docker run --rm --name "$db-migrate" --network "container:$db" -v "$PWD/db/migrations:/flyway/sql:ro" \
    -e "FLYWAY_JDBC_PROPERTIES_options=-c pointer.app=$APP_PGUSER -c pointer.backup=$BACKUP_PGUSER" \
    -e FLYWAY_URL=jdbc:postgresql://127.0.0.1:5432/unit -e FLYWAY_USER=unit -e FLYWAY_PASSWORD="$PGPASSWORD" \
    -e FLYWAY_CONNECT_RETRIES=20 flyway/flyway:13.15.0@sha256:9066bae496d1a249a5e70d181e6cf9e0cf3541f7aa9c910c9be28c80cae2e824 -q migrate
  (cd services/server && go vet ./... &&
    PGHOST=127.0.0.1 PGPORT="$(docker port "$db" 5432/tcp | cut -d: -f2)" PGUSER=unit PGDATABASE=unit PGSSLMODE=disable \
      TEST_TEMPLATE=unit go test -vet=off -count=1 ./...)
  docker rm -f "$db"
}
contract() (
  cd deploy/tests
  npm ci --no-audit --no-fund
  node -e "require('@apidevtools/swagger-parser').validate('../../contracts/openapi.yaml').then(()=>console.log('OpenAPI OK'))"
  node demo-contract.mjs
  if [[ "$pr_checks" == 1 ]]; then
    node node_modules/playwright-core/cli.js install --with-deps --no-shell chromium
  fi
)
offline_tests() {
  bash -n deploy/check.sh
  sh -n deploy/backup.sh
  sh -n deploy/roles.sh
  node scripts/ci/docs.mjs
  python3 -B deploy/tests/release.py
  python3 -B deploy/tests/backup_archive.py
  python3 -B deploy/tests/evidence_originals.py
  node deploy/tests/load/acceptance.test.mjs
  (cd deploy/trust && go vet ./... && go test -vet=off -count=1 ./...)
}
vue_tests() {
  npm ci --prefix apps/web --no-audit --no-fund
  npm test --prefix apps/web
}
# The web Dockerfile runs the Vue type check and production build.
images() { docker compose -p "$VERSION" -f deploy/compose.yaml build api web; }

# These parts do not depend on each other. Each keeps its own log.
parts=(server_tests contract)
if [[ -n "${PRELOADED_MANIFEST:-}" ]]; then
  cp "$PRELOADED_MANIFEST" "$w/evidence/manifest.json"
  python3 -B deploy/release.py compare --manifest "$w/evidence/manifest.json"
else
  parts+=(images)
fi
if [[ "$pr_checks" == 1 ]]; then parts+=(offline_tests vue_tests); fi
pids=()
for part in "${parts[@]}"; do
  (set -e; "$part") > "$w/evidence/$part.log" 2>&1 &
  pids+=($!)
done
failed=0
for i in "${!parts[@]}"; do
  if wait "${pids[$i]}"; then echo "${parts[$i]} OK"; else
    failed=1
    echo "${parts[$i]} FAILED" >&2
    if [[ "$pr_checks" != 1 ]]; then tail -40 "$w/evidence/${parts[$i]}.log" >&2; fi
  fi
done
test "$failed" = 0
if [[ "$pr_checks" == 1 ]]; then
  if ! python3 -Bu deploy/tests/verify.py > "$w/evidence/matrix.log" 2>&1; then
    echo "Four-topology verification failed" >&2
    exit 1
  fi
  echo '4 of 4 deployments passed'
  exit 0
fi
python3 -Bu deploy/tests/verify.py
if [ "${LOAD:-}" = 1 ]; then
  for step in up run down; do
    python3 -Bu deploy/tests/load/load.py "$step" 2>&1 | tee "$w/evidence/load-$step.log"
  done
fi
if [[ -n "${PRELOADED_MANIFEST:-}" ]]; then
  python3 -B deploy/release.py compare --manifest "$w/evidence/manifest.json"
else
  docker image rm "pointer-server:$VERSION" "pointer-web:$VERSION"
fi
cd "$w"
test -z "$(docker ps -aq --filter "name=$RUN_ID")"
test -z "$(docker network ls -q --filter "name=$RUN_ID")"
mounts=$(docker ps -a --no-trunc --format '{{.Mounts}}')
if grep -Fq "$w/" <<< "$mounts"; then exit 1; fi
python3 -B - <<'PY'
from datetime import date
import os
from pathlib import Path
import shutil
work, task = Path.cwd(), os.environ['TASK']
if work.parent != Path.home() / 'workspace/tests/pointer' / task or work / 'tmp' != Path(os.environ['TMPDIR']):
    raise RuntimeError('Unexpected work directory')
for name in ('src', 'docker', 'cache', 'tmp'):
    path = work / name
    if path.resolve() != path:
        raise RuntimeError('Unexpected work directory')
    for directory, _, _ in os.walk(path):
        os.chmod(directory, 0o700)
    shutil.rmtree(path)
(work / 'KEEP.md').write_text(f'Pointer {task} {date.today()}。保留 evidence 供發布核對。新版驗收取代本批且無追溯需求時可重新評估清理。\n')
PY
echo "$TASK PASS, evidence in $w/evidence"
