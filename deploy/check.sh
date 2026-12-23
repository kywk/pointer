#!/usr/bin/env bash
# Run on the local Docker host. Keep the isolated run available for evidence review.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
base="$HOME/workspace/tests/pointer/T01"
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
export TMPDIR="$w/tmp" npm_config_cache="$w/cache/npm" XDG_CACHE_HOME="$w/cache"
export GOCACHE="$w/cache/build" GOPATH="$w/cache/go" GOMODCACHE="$w/cache/go/pkg/mod" GOTOOLCHAIN=local
export VERSION="pointer-$(basename "$w" | tr '.' '-' | tr '[:upper:]' '[:lower:]')"
export TLS_DIR="$w/docker/tls" PGPASSWORD="$(openssl rand -hex 24)"
mkdir "$TLS_DIR"
rsync -rlt --exclude=.git --exclude=node_modules --exclude=dist --exclude=.env ./ "$w/src/"
cd "$w/src"
(cd services/server && go test ./... && go vet ./...)
(cd deploy/tests && npm ci --no-audit --no-fund &&
  node -e "require('@apidevtools/swagger-parser').validate('../../contracts/openapi.yaml').then(()=>console.log('OpenAPI OK'))")
docker compose -p "$VERSION" -f deploy/compose.yaml build api web
python3 -Bu deploy/tests/verify.py | tee "$w/evidence/matrix.txt"
docker image rm "pointer-server:$VERSION" "pointer-web:$VERSION"
