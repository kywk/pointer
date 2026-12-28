# 技術堆疊

> 上層規範：[AGENTS.md](../AGENTS.md)

技術堆疊、執行期版本與核心架構選型（Vue 3/TS、Go 1.27+、PostgreSQL 17/Flyway）。

## 前端（`apps/web/`）

- **框架與建置**：Vue 3.5（Composition API + `<script setup lang="ts">`）、TypeScript 5.9、Vite 7、Vue Router 4、Pinia 3。
- **樣式與介面**：語意化原生 HTML + 共用樣式（[main.css](../apps/web/src/main.css)），不引入大型第三方 UI 元件庫；圖表以 [ChartFrame.vue](../apps/web/src/ChartFrame.vue) 搭配數值表呈現；高風險確認以原生 `<dialog>`（[ConfirmDialog.vue](../apps/web/src/ConfirmDialog.vue)）實作。
- **靜態供應與反向代理**：Nginx（[apps/web/nginx.conf](../apps/web/nginx.conf)），負責 TLS、CSP、`/assets/` 不可變快取、`/brand/` 快取、gzip 壓縮與 `/api/` 代理。
- **執行期**：Node.js 22.24+ 或 24（建置映像採 Node 24.21.0）。

## 後端（`services/server/`）

- **語言與架構**：Go 1.27+ 模組化單體（[ADR-0005](../docs/adr/0005-go-modular-monolith.md)），單一二進位檔支援 `all`、`api`、`worker`、`bootstrap`、`reset-account`、`health`、`recover` 模式，另含離線工具 `pointer-cli`。
- **關鍵函式庫**：`pgx/v5`（連線池 `MaxConns >= 32`、關閉 JIT）、`go-oidc/v3`、`argon2id`、`pquerna/otp`、`osv-scalibr`、`packageurl-go`、`go-cvss`。
- **HTTP 契約**：OpenAPI 3.1 定義於 [contracts/openapi.yaml](../contracts/openapi.yaml)；`Observe` 中介層提供 `X-Request-Id` 追蹤與 gzip 壓縮。

## 資料儲存與遷移（`db/migrations/`）

- **資料庫**：PostgreSQL 17.12（承擔業務資料、全文檢索、背景工作佇列與通知 Outbox，無須 Redis／Kafka／Elasticsearch，見 [ADR-0006](../docs/adr/0006-postgresql-job-queue.md)）。
- **遷移管理**：Flyway 13.15.0，目前最新為 `V27`（**保留跳號 `V19`**），並同步維護 [platform/http.go](../services/server/internal/platform/http.go) 的 `schema` 常數與 `afterMigrate.sql` 角色授權。
