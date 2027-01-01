# 驗證

> 上層規範：[AGENTS.md](../AGENTS.md)

先照[本機開發指南](../docs/guides/local-development.md)在 `~/workspace/tests/pointer/<任務>/` 建立隔離副本，再依變更範圍執行。

| 變更 | 必跑 |
| --- | --- |
| Go | `go vet ./... && go test -count=1 ./...`。沒有 `TEST_TEMPLATE` 時資料庫案例會略過，回報時要說明 |
| SQL 或索引 | 另以大量資料比對新舊回應相同，並附 `EXPLAIN ANALYZE` 或耗時 |
| Vue／TS | `npm test` 與 `npm run build`（含型別檢查），目錄 `apps/web` |
| 介面文字、語言包 | `npm run check:locales --prefix apps/web`，並以兩種語言查看畫面 |
| 版型、樣式、導覽 | 另跑 `node deploy/tests/ui-alignment.mjs`（8 種視窗，可用 `VIEWPORTS` 分組平行），並查看截圖 |
| 契約或展示資料 `demoFetch.ts` | `node deploy/tests/demo-contract.mjs`（展示站回應須符合 OpenAPI，寫入須生效或明確拒絕） |
| 官網或展示版 | `node --test scripts/site/home.test.mjs`、`node scripts/site/build.mjs`、`node scripts/site/preview.mjs` |
| 部署腳本 | `bash -n deploy/check.sh && sh -n deploy/backup.sh && sh -n deploy/roles.sh && python3 -B deploy/tests/release.py` |
| 契約、權限或跨模組 | `bash deploy/check.sh <任務>`，例如 `T03` |
| 文件 | `node scripts/ci/docs.mjs`（連結、錨點、中英成對與標題結構） |
| 結案 | `git diff --check`，移除自己建立的容器與暫存 |
