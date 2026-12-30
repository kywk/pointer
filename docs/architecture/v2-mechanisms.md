# Pointer 第二版系統機制、架構流程圖與資料模型

本文件補充第一版的[核心機制](mechanisms.md)與[介面契約](interfaces.md)，定義第二版「Husky SBOM 推送 → 兩階段影響分析 → 受控代理程式碼查核 → 三層總覽與 VEX 輸出」的完整技術機制。

## 1　端到端產品線架構與資料流

```mermaid
flowchart LR
    subgraph CI["CI/CD 與上游工具"]
        H["Husky Plugin / CI"]
    end

    subgraph PUB["公開情資與公開 AI"]
        F["公開情資來源 / 離線包"]
        PAI["公開情資 AI\n(OpenAI 相容 / Corgi)"]
    end

    subgraph PTR["Pointer 核心（企業內網）"]
        API["Go API\n(SBOM 推送 / 總覽 / 報告 / VEX)"]
        DB[("PostgreSQL\n清冊・判定・功能面・分析佇列")]
        W["Go Worker\n階段一比對・派發器・快取"]
        WEB["Vue 3 網站\n左側欄・三層總覽・兩段式報告"]
    end

    subgraph CTRL["受控程式碼分析環境（內網唯讀）"]
        AGT["受控分析代理\n(Controlled Agent)"]
        GIT[("企業 Git 儲存庫\n唯讀檢出 commitSha")]
    end

    H -->|"1. 推送 CycloneDX SBOM\n+ repoUrl / commitSha"| API
    F -->|"2. 更新公開公告與 CVSS/KEV"| W
    W -->|"3. 僅送公開公告文本"| PAI
    PAI -->|"4. 回傳受影響功能面\n(模組・符號・設定條件)"| W
    API <--> DB
    W <--> DB
    W -->|"5. 階段一：確定性版本比對\n建立確認命中與告警"| DB
    W -->|"6. 階段二：派發高危命中任務\n(repoUrl・commitSha・功能面・相依路徑)"| AGT
    AGT -->|"7. 唯讀檢出對應 commit"| GIT
    AGT -->|"8. 回傳程式碼使用判定與證據鏈"| API
    WEB <--> API
```

**核心安全邊界（見 [ADR-0011](../adr/0011-two-stage-impact-and-controlled-code-analysis.md)）**：
- `PAI`（公開情資 AI）只看公開公告，不接觸任何公司清冊、服務名稱或原始碼。
- `AGT`（受控分析代理）運行於企業受控網段，持有唯讀 Git 憑證，僅依 Pointer 派發的單次任務檢出指定 `commitSha`，回傳結構化判定與精簡證據片段（檔名、行號、精簡摘錄），不外洩整份原始碼。

## 2　兩階段判定與快取狀態機

```mermaid
flowchart TD
    S1["階段一：確定性版本比對\n(SBOM 元件版本 vs 公告範圍)"] --> R1{"階段一結果"}
    R1 -->|確認不受影響| E1["結束：確認不受影響"]
    R1 -->|公告未涵蓋版本| U1["不建告警\n標註「版本範圍不明（未知）」"]
    R1 -->|疑似命中 / 無法判定| M1["交資安覆核 / 清冊品質報告"]
    R1 -->|確認命中| AL["建立或更新告警\n(依 CVSS/KEV 立即或摘要通報)"]

    AL --> G1{"符合自動觸發條件？\n(正式環境 且 立即處理/重)"}
    G1 -->|否| MAN["等待授權人員手動觸發"]
    G1 -->|是| C1{"命中分析快取？\n(vuln + purl + surfaceRev + commit/hash)"}
    MAN -->|手動點擊分析| C1

    C1 -->|是| HIT["重用既有程式碼使用判定\n標註快取來源"]
    C1 -->|否| Q["寫入 analysis_job 佇列\n狀態：分析中"]
    Q --> AGT["受控分析代理唯讀檢出並分析"]
    AGT --> R2{"階段二回報結果"}
    R2 -->|找到呼叫/啟用| V_USED["確認使用（附證據鏈）\n總覽與告警置頂"]
    R2 -->|反射/動態條件不明| V_SUS["疑似使用（附依據）\n建議人工覆核"]
    R2 -->|範圍內查無使用| V_NOT["未發現使用（AI 研判）\n維持告警，提供一鍵人工確認"]
    R2 -->|無座標/無權限/逾時| V_UND["無法判定（附原因＋重試鈕）"]
```

## 3　受控分析代理派發與回報循序圖

```mermaid
sequenceDiagram
    participant W as Pointer Worker
    participant DB as PostgreSQL
    participant A as 受控分析代理 (Corgi / A2A)
    participant G as 企業 Git (唯讀)
    participant API as Pointer API

    W->>DB: 領取待分析任務 (analysis_job)
    W->>A: POST 任務派發 (taskId, repoUrl, commitSha, packageKey, dependencyPaths, vulnerableSurface)
    A-->>W: 202 Accepted (externalTaskId)
    A->>G: 唯讀檢出 commitSha (shallow checkout)
    A->>A: 搜尋相依呼叫點 / 設定檔 / AI 語意驗證
    A->>API: POST /api/v1/internal/analysis-jobs/{id}/result (帶簽章或服務憑證)
    API->>DB: 驗證狀態與證據格式，寫入 code_usage_assessment 與快取索引
    Note over W,DB: 若超過逾時門檻未回報，Worker 主動輪詢狀態或標記為「無法判定（逾時）」供重試
```

## 4　人工確認與 VEX 輸出流程

```mermaid
stateDiagram-v2
    [*] --> AiNotUsed : 代理回報「未發現使用」
    AiNotUsed --> HumanExcluded : 開發/資安一鍵確認並填寫備註
    AiNotUsed --> HumanOverrideUsed : 人工複查發現實際有使用（如動態反射）
    HumanExcluded --> VexExported : 匯出 OpenVEX / CycloneDX VEX
    HumanOverrideUsed --> AlertActive : 轉為「確認使用」繼續修復流程
    VexExported --> [*]
```

## 5　資料模型與 Flyway 遷移規劃（V23 ～ V28）

接續現有最新遷移 `V22__deployment_fact.sql`（保留 V19 空號），新增下列遷移並同步更新 [schema](../../services/server/internal/platform/http.go)：

| 遷移版本 | 目的與主要資料表／欄位 |
| --- | --- |
| `V23__source_coordinates_and_ci_ingest.sql` | 1. `build` 新增 `repo_url`、`commit_sha`、`branch`、`source_provider`、`ingest_source`（`manual` / `husky` / `ci`）。<br>2. 新增 `ingest_token`（服務／專案範圍 CI 推送憑證、雜湊密鑰、權限範圍、到期與撤銷時間）。 |
| `V24__vulnerable_surface.sql` | 1. 新增 `vulnerable_surface`（對應 `vulnerability_id` 與 `package_key`，記錄 `revision`、`summary`、`affected_modules[]`、`affected_symbols[]`、`required_conditions`、`citations` JSONB、`provider`、`confidence`、`generated_at`）。 |
| `V25__code_usage_analysis.sql` | 1. 新增 `code_usage_assessment`（對應 `assessment_id`、`build_id`、`surface_id`、`verdict`: `used` \| `possibly_used` \| `not_used` \| `undetermined` \| `pending`、`confidence`、`evidence_chain` JSONB（相依路徑＋檔案路徑＋行號＋摘錄）、`search_scope`、`failure_reason`、`cache_key`、`cached_from_id`、`reviewed_by`、`reviewed_at`、`review_note`）。<br>2. 新增 `analysis_job`（PostgreSQL 佇列：`code_usage_id`、`status`、`external_task_id`、`attempts`、`timeout_at`、`last_error`）。 |
| `V26__severity_and_overview_indexes.sql` | 1. 補齊 `alert`、`assessment`、`code_usage_assessment` 的複合索引，支援三層總覽漏斗統計、五階分數分布聚合（`immediate`／`critical`／`high`／`medium`／`low`／`unscored`）與依程式碼使用判定篩選告警。 |
| `V27__matching_indexes.sql` | 漏洞合併、SBOM 匯入工作與依清冊比對的索引。 |
| `V28__component_containment_index.sql` | 依清冊查詢所含軟體，加速團隊的元件清單。 |

## 6　OpenAPI 契約異動清單（同步 `contracts/openapi.yaml`）

| 類別 | 路徑 | 權限 | 說明 |
| --- | --- | --- | --- |
| CI/CD 推送 | `POST /api/v1/services/{id}/sboms/ingest` | CI Token（服務範圍） | 供 Husky plugin 推送 CycloneDX 1.6/1.7 JSON 與原始碼座標，回傳 `buildId`、`sbomId` 與已排程比對工作 |
| 憑證管理 | `GET/POST/DELETE /api/v1/services/{id}/ingest-tokens` | `team_owner` / `security_admin` | 建立、列舉、撤銷服務層級 CI 推送 Token（僅建立當下顯示明文一次） |
| 功能面檢視 | `GET /api/v1/vulnerabilities/{key}/surfaces` | `member` | 取得公開 AI 萃取之受影響功能面與出處 |
| 程式碼分析 | `POST /api/v1/assessments/{id}/code-usage/analyze` | 授權成員 | 手動觸發或重試第二階段程式碼使用分析（支援 `force: true` 繞過快取） |
| 人工確認 | `POST /api/v1/assessments/{id}/code-usage/confirm` | 授權成員／資安 | 一鍵採納「未發現使用」排除／降級，或覆寫為「確認使用」（寫入稽核） |
| 代理回報 | `POST /api/v1/internal/analysis-jobs/{id}/result` | 受控代理憑證 | 接收受控分析代理回傳的判定、證據鏈與執行摘要 |
| 報告與 VEX | `GET /api/v1/vulnerabilities/{key}/report`、`GET /api/v1/alerts/{id}/report` | 授權成員 | 依 `format=json\|markdown\|pdf` 輸出兩段式影響評估報告 |
| VEX 匯出 | `GET /api/v1/services/{id}/vex` | 授權成員 | 輸出 OpenVEX 0.2 或 CycloneDX VEX JSON（僅含已確認排除／影響狀態） |
| 三層總覽 | `GET /api/v1/overview`（擴充回傳結構） | `member` | 新增 `funnel`（四段漏斗數字）、`severityBands`（含立即處理與輕／中／重／嚴重／未評分）、`health`（單行健康聚合），告警列附 `codeUsageVerdict` 與 `severity` |

## 7　後端模組邊界

沿用 [Go 模組化單體](../adr/0005-go-modular-monolith.md)，在 `services/server/internal/` 以兩個模組承擔第二階段，避免把程式碼分析邏輯混進公開情資 `ai/` 模組：
- `internal/surface/`：公開情資受影響功能面萃取、版本管理與查詢（呼叫既有公開 AI 供應端）。
- `internal/reachability/`：第二階段程式碼使用分析佇列、快取鍵計算、受控代理派發與回報驗簽、人工確認與 VEX 序列化。
- 既有的 `inventory/` 擴充 CI 推送端點與原始碼座標；`overview/` 升級為三層漏斗與分數分布聚合；`alerts/` 與 `exposure/` 關聯呈現兩段式報告與單一證據鏈。
