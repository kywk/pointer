# Pointer 本機開發與驗證指南

[English](local-development.en.md) | **繁體中文**

本指南說明 Pointer 前後端本機開發工具鏈、隔離驗證規範與常用檢查指令。

## 1. 環境需求

- **Go**：1.27.5 以上。較舊的 Go 1.21+ 會依 `go.mod` 自動下載所需版本
- **Node.js**：22.24+ 或 24（建置映像採 Node 24.24.0）
- **瀏覽器**：Google Chrome 或 Chromium（供多解析度 UI 回歸使用）
- **容器與工具**（完整端到端驗收用）：Docker Compose 5+、Python 3.11+、OpenSSL、rsync

> **隔離環境紅線**：禁止在專案目錄內建立 `apps/web/node_modules`、`apps/web/dist` 或測試暫存檔。所有建置、測試依賴、快取、截圖與容器資料一律置於 `~/workspace/tests/pointer/<任務>/`。

---

## 2. 後端 Go 開發與測試

在 `services/server` 執行靜態檢查與純單元測試（不需資料庫）：

```bash
WORK="$HOME/workspace/tests/pointer/dev-go"
mkdir -p "$WORK"/{tmp,gocache}
export TMPDIR="$WORK/tmp" GOCACHE="$WORK/gocache"
cd services/server
go vet ./... && go test -count=1 ./...
```

- 未設定 `TEST_TEMPLATE` 時，依賴真實 PostgreSQL 的整合案例會自動略過，但所有核心領域（`matching`、`alerts`、`reachability`、`report`、`overview`、`mirror`、`coordinate`、`bundle`、`platform` 等）皆有純單元測試即時回饋。
- 若需連同 PostgreSQL 整合案例完整執行，請透過 `bash deploy/check.sh <run-id>` 或設定 `TEST_TEMPLATE` 指向已遷移至 `V28` 的樣板資料庫。

---

## 3. 前端 Vue／TS 開發、建置與 UI 回歸

同步程式碼至 `~/workspace/` 隔離副本後執行：

```bash
WORK="$HOME/workspace/tests/pointer/dev-web"
mkdir -p "$WORK"/{work,home,tmp,npm-cache,screens}
rsync -a --delete --exclude='.git' --exclude='/local/' --exclude='node_modules' --exclude='dist' ./ "$WORK/work/"

export HOME="$WORK/home"
export TMPDIR="$WORK/tmp"
export npm_config_cache="$WORK/npm-cache"
export SCREENS="$WORK/screens"
export CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

npm ci --prefix "$WORK/work/apps/web"
npm test --prefix "$WORK/work/apps/web"
npm run build --prefix "$WORK/work/apps/web"
npm ci --prefix "$WORK/work/deploy/tests"
(cd "$WORK/work" && node deploy/tests/ui-alignment.mjs)
```

- `npm test` 執行前端行為測試（`apps/web/tests/*.test.mjs`）。
- 複製時必須排除 `local/`，其中有金鑰與實機設定。
- `npm run build` 依序執行 `vue-tsc --noEmit` 與 `vite build`。
- `ui-alignment.mjs` 透過合成 API 驗證 1920×1080、1440×900、1280×800、1024×768、960×700、640×400、390×844、320×568 全 8 組視口與鍵盤／焦點／側欄行為。

---

## 4. 部署腳本檢查與端到端驗收

- **免容器快速檢查**：
  ```bash
  bash -n deploy/check.sh && sh -n deploy/backup.sh && sh -n deploy/roles.sh &&
    TMPDIR="$HOME/workspace/tests/pointer/dev-release" python3 -B deploy/tests/release.py
  ```
- **四種拓撲＋契約＋V2 端到端驗收**：
  ```bash
  bash deploy/check.sh <run-id>
  # 含參考負載壓測（需閒置主機與約 70 分鐘）：
  LOAD=1 bash deploy/check.sh <run-id>
  ```

---

## 5. 結案清理

驗證完成後確認 `git diff --check` 無空白錯誤、來源目錄無殘留測試產物，並清除本次於 `~/workspace/tests/pointer/` 建立的暫存目錄。
