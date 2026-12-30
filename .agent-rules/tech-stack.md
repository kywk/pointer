# 技術選型

> 上層規範：[AGENTS.md](../AGENTS.md)

確切版次以鎖檔與映像摘要為準：[package.json](../apps/web/package.json)、[go.mod](../services/server/go.mod)、[Dockerfile](../apps/web/Dockerfile)、[check.sh](../deploy/check.sh)。這裡只記錄選型與不能從程式直接看出的限制。

## 前端

- Vue 3.5（`<script setup lang="ts">`）、TypeScript 6、Vite 8、Vue Router 5、Pinia 4。TypeScript 7 尚不能搭配 `vue-tsc`，升級前先確認。
- 原生 HTML 加 [main.css](../apps/web/src/main.css)，不引入 UI 元件庫、圖表庫或外部字型。
- 測試用 Node 內建測試器，經 [tests/vite.mjs](../apps/web/tests/vite.mjs) 載入原始碼，不另裝測試框架。

## 後端

- Go 1.27.5 以上，單一執行檔以參數切換模式（[ADR-0005](../docs/adr/0005-go-modular-monolith.md)），標準函式庫 `net/http` 路由，pgx 直接寫 SQL，不用 ORM。
- 連線關閉 JIT：查詢很短，編譯比執行更久。
- SQL 中的 `OFFSET 0` 與 `MATERIALIZED` 用來固定查詢計畫，刪除前先在大量資料上量測。

## 資料與部署

- PostgreSQL 17 是唯一的資料服務，同時負責搜尋、工作佇列與待送通知（[ADR-0006](../docs/adr/0006-postgresql-job-queue.md)）。不加 Redis、Kafka 或搜尋引擎。
- Flyway 13 管理結構。Nginx 負責 TLS、HTTP/2、CSP、快取與預先壓縮的靜態檔。
- 所有基底映像以摘要鎖定。升級後以 `govulncheck` 與 `npm audit` 確認沒有已知漏洞。
