# Pointer Local Development & Verification Guide

English | [繁體中文](../../guides/local-development.md)

Run each block from the repository root in a fresh shell. Configure the [separate load generator](../../../deploy/tests/load/README.md) before using the example SSH alias `load-reader`.

## 1. Prerequisites

- **Go**: 1.27.5 or later. With automatic toolchain selection enabled, Go 1.21+ can download the version in `go.mod`
- **Node.js**: 22.24+ or 24 (production build image uses Node 24.24.0)
- **Browser**: Google Chrome or Chromium (for multi-viewport UI regression)
- **Containers & CLI** (for full E2E): Docker Compose 5+, Python 3.11+, OpenSSL, rsync

> **Workspace Isolation Rule**: Never create `apps/web/node_modules`, `apps/web/dist`, or temporary test outputs inside the repository directory. Keep all build artifacts, caches, screenshots, and Docker mounts under `~/workspace/tests/pointer/<task>/`.

---

## 2. Backend Go Checks & Unit Tests

```bash
WORK="$HOME/workspace/tests/pointer/dev-go"
mkdir -p "$WORK"/{tmp,gocache}
export TMPDIR="$WORK/tmp" GOCACHE="$WORK/gocache"
(cd services/server && go vet ./... && go test -count=1 ./...)
```

- When `TEST_TEMPLATE` is unset, PostgreSQL-backed integration tests skip automatically while all pure unit tests (`matching`, `alerts`, `reachability`, `report`, `overview`, `mirror`, `coordinate`, `bundle`, `platform`, etc.) run without a database.
- To run full PostgreSQL integration tests, run `bash deploy/check.sh T03` or point `TEST_TEMPLATE` to a template database migrated to the [server schema](../../../services/server/internal/platform/http.go) (currently V32).

---

## 3. Frontend Vue/TS Build, Unit Tests & 8-Viewport UI Regression

```bash
mkdir -p "$HOME/workspace/tests/pointer"
WORK=$(mktemp -d "$HOME/workspace/tests/pointer/dev-web.XXXXXX") || exit 1
mkdir -p "$WORK"/{work,home,tmp,npm-cache,screens}
rsync -a --exclude='.git' --exclude='/local/' --exclude='node_modules' --exclude='dist' ./ "$WORK/work/"

(
export HOME="$WORK/home"
export TMPDIR="$WORK/tmp"
export npm_config_cache="$WORK/npm-cache"
export SCREENS="$WORK/screens"
export CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

npm ci --prefix "$WORK/work/apps/web"
npm test --prefix "$WORK/work/apps/web"
npm run build --prefix "$WORK/work/apps/web"
npm ci --prefix "$WORK/work/deploy/tests"
cd "$WORK/work" && node deploy/tests/ui-alignment.mjs
)
```

- `npm test` runs all frontend unit and component tests (`apps/web/tests/*.test.mjs`, including `i18n.test.mjs`).
- Always leave out `local/` when copying. It holds keys and host settings.
- `npm run build` runs `vue-tsc --noEmit`, the language pack check and `vite build`.
- Set `VIEWPORTS=1440x900,390x844` to run only some viewports, for example to run several groups side by side.
- `ui-alignment.mjs` validates 8 viewports (1920×1080 down to 320×568), sidebar collapse/drawer, keyboard focus, and selected contrast and accessibility checks.

---

## 4. Deployment Script & Full E2E Checks

```bash
# Static release check without containers
mkdir -p "$HOME/workspace/tests/pointer/dev-release" &&
bash -n deploy/check.sh && sh -n deploy/backup.sh && sh -n deploy/roles.sh &&
  TMPDIR="$HOME/workspace/tests/pointer/dev-release" python3 -B deploy/tests/release.py

# Full 4-topology + OpenAPI + v2 E2E verification
bash deploy/check.sh T03
# Add LOAD=1 for 50-user reference load test (~70 min on idle host)
LOAD=1 LOAD_SSH=load-reader bash deploy/check.sh M6-load
```

---

## 5. Clean up

Before finishing, run `git diff --check`, confirm that the source directory holds no test output, and remove temporary directories created under `~/workspace/tests/pointer/`.
