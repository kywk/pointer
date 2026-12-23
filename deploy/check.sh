#!/usr/bin/env bash
# Run on the local Docker host. Keep the isolated run available for evidence review.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
base="$HOME/workspace/tests/pointer/T02"
mkdir -p "$base"
test "$(realpath "$base")" = "$base"
case "$(docker context inspect --format '{{.Endpoints.docker.Host}}')" in
  unix://*) ;;
  *) echo "Local Docker socket required" >&2; exit 1 ;;
esac
test -z "${DOCKER_HOST:-}"
w=$(mktemp -d "$base/$(date +%Y%m%d).XXXXXX")
echo "Test directory $w"
mkdir "$w"/{src,tmp,docker,cache,evidence}
printf 'Pointer T02 %s，測試執行中或中斷，先查核該批容器與掛載，再評估清理。\n' "$(date +%F)" > "$w/KEEP.md"
export TMPDIR="$w/tmp" npm_config_cache="$w/cache/npm" XDG_CACHE_HOME="$w/cache"
export GOTELEMETRY=off GOENV=off
export GOCACHE="$w/cache/build" GOPATH="$w/cache/go" GOMODCACHE="$w/cache/go/pkg/mod" GOTOOLCHAIN=local
export VERSION="pointer-$(basename "$w" | tr '.' '-' | tr '[:upper:]' '[:lower:]')"
export TLS_DIR="$w/docker/tls" PGPASSWORD="$(openssl rand -hex 24)"
export MASTER_KEY="$(openssl rand -base64 32)" PUBLIC_ORIGIN=https://localhost:8443
mkdir "$TLS_DIR"
rsync -rlt --exclude=.git --exclude=node_modules --exclude=dist --exclude=.env ./ "$w/src/"
cd "$w/src"
(cd services/server && go test ./... && go vet ./...)
(cd deploy/tests && npm ci --no-audit --no-fund &&
  node -e "require('@apidevtools/swagger-parser').validate('../../contracts/openapi.yaml').then(()=>console.log('OpenAPI OK'))")
docker compose -p "$VERSION" -f deploy/compose.yaml build api web
python3 -Bu deploy/tests/verify.py | tee "$w/evidence/matrix.txt"
docker image rm "pointer-server:$VERSION" "pointer-web:$VERSION"
cd "$w"
test -z "$(docker ps -aq --filter "name=$VERSION")"
test -z "$(docker network ls -q --filter "name=$VERSION")"
mounts=$(docker ps -a --no-trunc --format '{{.Mounts}}')
if grep -Fq "$w/" <<< "$mounts"; then exit 1; fi
python3 -B - <<'PY'
from datetime import date
import os
from pathlib import Path
import shutil
work = Path.cwd()
if work.parent != Path.home() / 'workspace/tests/pointer/T02' or work / 'tmp' != Path(os.environ['TMPDIR']):
    raise RuntimeError('Unexpected work directory')
for name in ('src', 'docker', 'cache', 'tmp'):
    path = work / name
    if path.resolve() != path:
        raise RuntimeError('Unexpected work directory')
    for directory, _, _ in os.walk(path):
        os.chmod(directory, 0o700)
    shutil.rmtree(path)
(work / 'KEEP.md').write_text(f'Pointer T02 {date.today()}。保留 evidence/matrix.txt 供發布核對。新版驗收取代本批且無追溯需求時可重新評估清理。\n')
PY
