# 驗證原則

> 上層規範：[AGENTS.md](../AGENTS.md)

前後端測試、隔離環境與多解析度 UI 回歸驗證原則。

## 隔離環境紅線

- 所有 npm 依賴、Vite 建置產物、快取、Go 暫存、Docker 臨時持久化目錄與截圖一律放在 `~/workspace/tests/pointer/<任務>/`，**禁止在專案目錄內產生 `node_modules/`、`dist/` 或測試資料**。

## 分層驗證指令

| 變更範圍 | 必跑驗證 |
| --- | --- |
| 後端 Go | 以 Go 1.27+ 在 `services/server` 執行 `go vet ./... && go test -count=1 ./...`（未設 `TEST_TEMPLATE` 會略過資料庫案例，回報時須明示） |
| 前端 Vue／TS | 在 `~/workspace/` 隔離副本執行 `npm ci --prefix apps/web && npm test --prefix apps/web && npm run build --prefix apps/web` |
| 前端版型／樣式／導覽 | 另於隔離副本執行 `node deploy/tests/ui-alignment.mjs`（涵蓋 1920×1080 至 320×568 全 8 組視口） |
| 部署腳本與 Compose | `bash -n deploy/check.sh && sh -n deploy/backup.sh && sh -n deploy/roles.sh && TMPDIR=<隔離目錄> python3 -B deploy/tests/release.py` |
| 完整端到端與契約 | `bash deploy/check.sh <run-id>`（參考負載另加 `LOAD=1`，詳見 [deploy/README.md](../deploy/README.md#重跑驗收)） |
| 結案前 | 執行 `git diff --check`，並清理本次建立於 `~/workspace/` 的暫存測試目錄 |
