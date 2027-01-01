# Pointer 第一版系統架構

[English](../en/architecture/overview.md) | 繁體中文

Pointer 部署在企業內網。系統把公開情資帶入內網，再對照公司的軟體清冊。即使外部網路或 AI 暫時無法使用，也能用已取得的情資判定影響、查看告警及處理修復。

本文件記錄已確認的架構設計。目錄列出主要模組，完整決策見 [ADR](../adr/)。業務規則與驗收情境見[第一版需求](../requirements/mvp.md)。

可離線開啟[系統架構圖](pointer-system.html)。另見[四張業務流程圖](flows.md)、[核心機制與資料模型](mechanisms.md)、[API 與 CLI 介面契約](interfaces.md)。

## 部署與資料流

```text
使用者 ── HTTPS ── 反向代理 ──┬── Vue 網站
                            └── Go API ──┐
                                        ├── PostgreSQL
                            Go Worker ──┘
```

第一版提供 Docker Compose 部署，前後端[在同一個版次建置與發布](../adr/0001-frontend-backend-monorepo.md)。可使用隨部署提供的 PostgreSQL，也能連接企業既有的 PostgreSQL。Kubernetes 部署方案留待後續階段。

1. 使用者透過網站登入及匯入清冊。手動登錄部署限該服務的 Team Owner 或 Security Admin，CD 流程亦可呼叫 API 回報單次部署事件或[完整部署快照](../adr/0007-deployment-snapshot-for-closure.md)。
2. Worker 定期更新公開情資，或處理離線匯入的資料包。AI 僅能接觸公開情資，無權讀取公司的清冊或服務對應。
3. Worker 在內網比對清冊、公告與部署證據，依規則決定是否產生或更新告警、是否需要通報。
4. 需要通報時，系統在同一筆資料庫交易寫入告警變更及待送通知。Worker 依服務收件設定、CVE 與收件團隊彙整，負責派送與重試。收件人登入後，API 依角色及服務授權提供明細。

[通知中心](../requirements/experience.md)分別追蹤收件人的閱讀狀態與各服務的告警進度。AI 可整理每日公開情資，內部命中統計與處理進度由內網服務依授權產生。

### 情資來源的連線模式

| 模式 | 如何更新 | 對公司的清冊有何影響 |
| --- | --- | --- |
| Direct | 直接連線至公開情資來源 | 下載公開資料集，在內網比對 |
| Proxy | 透過公司指定的 HTTP 或 HTTPS 代理伺服器連線 | 比對仍在內網完成 |
| Offline | 匯入由外部取得的情資資料包 | 無須從內網連線至公開漏洞查詢服務 |

三種模式都避免將公司套件清單逐筆送往外部查詢。情資資料包提供漏洞資訊，SBOM 提供公司軟體清冊，兩者用途不同。離線環境可用的登入、AI 與通知管道取決於內網可達的服務。

同一 Go 專案另提供獨立的 `pointer-cli`，在連網主機建立附清單及簽章的完整或增量情資包。隔離環境驗證通過後才更新本機資料，失敗時保留原版本。詳見[離線更新決策](../adr/0008-offline-intelligence-import.md)。

## 程式與模組

前端採 Vue 3、TypeScript、Vite、Vue Router 與 Pinia，搭配語意化原生 HTML 與共用樣式（無額外大型 UI 套件相依）。以 Vue [ChartFrame](../../apps/web/src/ChartFrame.vue) 呈現趨勢與數值表，重建時須保留[圖表操作與表格檢視](../requirements/experience.md#版面與互動)。

```text
pointer/
├── apps/web/                 Vue 網站
├── services/server/          Go 後端
│   ├── cmd/                  伺服器與獨立 pointer-cli 執行入口
│   └── internal/
│       ├── intelligence/     情資來源、蒐集與匯入
│       ├── mirror/           連網端下載與建立離線鏡像
│       ├── coordinate/       套件座標與版本範圍
│       ├── overview/         依角色彙整首頁
│       ├── watch/            關注清單與訂閱
│       ├── inventory/        建置版本、SBOM 與相依關係
│       ├── deployment/       部署證據與有效部署版本
│       ├── matching/         元件及版本比對
│       ├── alerts/           告警、修復與風險接受
│       ├── notification/     收件人、通知派送及重試
│       ├── ai/               公開情資的 AI 串接
│       ├── surface/          公開情資受影響功能面萃取
│       ├── reachability/     受控程式碼使用分析、快取、人工確認與 VEX 匯出
│       ├── report/           兩段式影響評估報告（JSON／Markdown／PDF）
│       ├── exposure/         跨清冊比較與服務影響
│       ├── bundle/           離線情資包格式與簽章
│       ├── recovery/         還原與派送對帳
│       ├── retention/        保存與清理
│       ├── platform/         共用工作佇列與連線
│       └── identity/         登入、角色與團隊權限
├── contracts/                前後端及整合 API 契約
├── db/migrations/            Flyway 資料庫變更
├── deploy/                   部署設定
└── docs/                     需求與設計決策
```

[Go 模組化單體](../adr/0005-go-modular-monolith.md)提供三種執行模式。小型環境以 `all` 同時執行 API 與背景工作。拆開執行時，`api` 處理網站及整合請求，`worker` 執行情資蒐集、比對與通知派送，兩者共用資料庫。

## 資料儲存與背景工作

[PostgreSQL](../adr/0006-postgresql-job-queue.md) 是第一版唯一必要的資料儲存服務，資料庫結構由 Flyway 管理。第一版無須額外部署 Redis、Kafka、Elasticsearch 或向量資料庫。

| 資料與工作 | 設計 |
| --- | --- |
| CVE、評分歷史、服務、元件、部署、告警 | 關聯式資料表，保留判定依據 |
| 歷次 SBOM 與情資原文 | JSONB 或原始文件欄位，依是否需要保留原始內容選擇 |
| 情資搜尋 | PostgreSQL 全文檢索 |
| 背景工作 | PostgreSQL 工作佇列，可由多個 Worker 分工領取 |
| 通知派送 | Transactional Outbox 記錄待送通知，Worker 分管道重試，另依各筆告警接手狀態判定是否升級 |
| 稽核紀錄 | 獨立資料表，記錄重要設定異動、風險接受與告警結案 |

## 登入與整合邊界

- 提供本機帳號與 [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html) 單一登入。系統與資安管理者都須完成 MFA。角色、服務歸屬和協作授權共同決定可見範圍。
- CI/CD 以獨立服務憑證回報授權範圍內的部署。整合密鑰加密保存，主金鑰與資料庫分開管理，見[安全與維運規格](../requirements/security-operations.md)。
- AI 可停用、直連 OpenAI 相容端點或透過 Corgi 呼叫代理。獨立 A2A 介面留供擴充。公開情資摘要與第二階段受控程式碼分析遵循[兩段式影響分析邊界](../adr/0011-two-stage-impact-and-controlled-code-analysis.md)。
- 電子郵件、瀏覽器系統彈窗與外部即時通訊預設只顯示漏洞編號、嚴重程度和情報站連結。服務名稱、版本與影響明細留在需登入且受權限控管的站內頁面。
