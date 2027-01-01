# 模組地圖

> 上層規範：[AGENTS.md](../AGENTS.md)

| 路徑 | 職責 |
| --- | --- |
| `apps/web/src/` | 每個網址一個 `*Page.vue`，網址表在 `routes.ts`，導覽與權限在 `navigation.ts` |
| `apps/web/src/locales/`、`site/locales/` | 產品與官網的語言包（JSON）。核心在 `apps/web/src/i18n/`，由 DogStack 同步 |
| `apps/web/tests/` | 前端行為測試 |
| `services/server/cmd/` | `pointer` 伺服器與 `pointer-cli` 離線打包工具 |
| `services/server/internal/` | 領域模組，見下表 |
| `contracts/openapi.yaml` | HTTP 契約的唯一來源 |
| `db/migrations/` | Flyway 遷移與遷移後授權 |
| `deploy/` | Compose、備份、發布與端到端驗收 |
| `site/`、`scripts/site/` | 官網與合成資料展示版 |
| `docs/` | 需求、架構、決策（ADR）、指南與追蹤 |

## 前端共用機制

新增畫面時沿用，不另寫一套。

| 檔案 | 用途 |
| --- | --- |
| `session.ts` | 身分、API 呼叫、逾時、CSRF 與下載 |
| `usePaged.ts`、`ListStatus.vue` | 分頁清單、取消舊請求、筆數與重試 |
| `useFilters.ts` | 篩選條件存放在網址 |
| `recall.ts` | 返回時先顯示上次內容 |
| `useTask.ts`、`useExport.ts` | 單次操作與匯出的進度、錯誤與成功訊息 |
| `chunks.ts` | 預先載入頁面、改版後復原 |

## 後端模組

| 領域 | 模組 |
| --- | --- |
| 公開情資 | `intelligence` 來源與搜尋、`mirror`／`bundle` 離線包、`ai` 摘要、`surface` 受影響功能面、`watch` 關注清單 |
| 資產 | `inventory` 清冊、`deployment` 部署證據、`coordinate` 套件座標與版本 |
| 判定 | `matching` 版本比對、`reachability` 程式碼使用與 VEX、`alerts` 告警生命週期 |
| 呈現 | `overview` 總覽、`exposure` 影響與比較、`report` 影響報告 |
| 平台 | `identity` 登入、授權與分頁、`notification` 派送、`recovery`、`retention`、`platform` 佇列與連線 |
| 測試 | `testdb` 樣板資料庫、`testapi` HTTP 測試端 |
