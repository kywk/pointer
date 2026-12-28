# Pointer 第二版開發計畫與分工任務（M7 ～ M11）

本計畫依[第二版規格](../../requirements/v2-spec.md)、[第二版系統機制](../../architecture/v2-mechanisms.md)與 [DESIGN.md v2.0.0](../../../DESIGN.md) 拆為五個可獨立驗收的里程碑（M7～M11，任務編號接續第一版自 `T16` 起編列）。

## 分批交付路線圖

| 里程碑 | 任務 | 完成時可獨立展示與驗收的成果 |
| --- | --- | --- |
| **M7 導覽升級與分數統一** | `T16`～`T17` | 全站切換為 DogStack 左側欄版型（對齊 Whippet／Husky），全站統一明確 CVSS 分數與「輕／中／重／嚴重＋立即處理」呈現，並補齊「公告未涵蓋版本」未知標註 |
| **M8 Husky CI/CD 對接與原始碼座標** | `T18` | 支援 Husky plugin 透過 API Token 主動推送 CycloneDX SBOM 與 `repoUrl`／`commitSha` 原始碼座標，並提供憑證管理介面 |
| **M9 兩階段影響分析核心** | `T19`～`T21` | 公開 AI 萃取受影響功能面、受控分析代理派發／回報與跨建置快取、人工一鍵確認與「相依路徑 → 程式碼呼叫點」證據鏈 |
| **M10 三層聚焦總覽與兩段式報告** | `T22`～`T23` | 新版三層總覽（風險漏斗＋分數分布／2:1 今日行動／情資動態）、CVE 與告警兩段式影響報告與 Markdown／PDF 匯出 |
| **M11 VEX 標準化與端到端驗收** | `T24` | OpenVEX／CycloneDX VEX 匯出、完整 UI 回歸（含側欄斷點與 WCAG 2.2 AA）、受控代理端到端情境驗收 |

---

## 分工任務表（T16 ～ T24）

| 任務 | 里程碑 | 主責角色 | 直接前置 | 涉及檔案與模組 | 驗收條件 | 狀態 |
| --- | --- | --- | --- | --- | --- | --- |
| **T16 左側欄外殼與響應式導覽** | M7 | 前端架構 | 無 | `apps/web/src/App.vue`、`navigation.ts`、`main.css`、側欄元件、`deploy/tests/ui-alignment.mjs` | 對齊 [DESIGN.md](../../../DESIGN.md) `2.0.0`：`≥1280px` 展開 248px、`961–1279px` 收合 68px（記憶 `pointer.sidebar`）、`≤960px` 抽屜、左下「更多功能」、180ms 過渡、無側邊彩條、WCAG 2.2 AA 與多尺寸截圖通過 | 已完成 |
| **T17 分數分級統一與未涵蓋版本標註** | M7 | 全端開發 | 無 | `apps/web/src/reading.ts`、`assessment.ts`、各清單／詳情頁、`services/server/internal/matching/`、`exposure/` | 全站統一顯示明確 CVSS 數值＋`輕/中/重/嚴重`＋`立即處理`＋`CVSS 未評分`；`unlisted is unknown` 於清冊品質與 CVE 報告明示「版本範圍不明（未知）」（V2-07、V2-10） | 已完成 |
| **T18 Husky CI/CD SBOM 推送與原始碼座標** | M8 | 資產與身分 | 無（可與 M7 平行） | `V23__source_coordinates_and_ci_ingest.sql`、`contracts/openapi.yaml`、`internal/inventory/`、`internal/identity/`、服務設定頁 | 提供服務範圍 CI Token 管理與 `POST /services/{id}/sboms/ingest`，儲存 `repoUrl`/`commitSha`/`branch` 並觸發比對；越權 Token 拒絕並記稽核（V2-01） | 已完成 |
| **T19 公開情資受影響功能面萃取** | M9 | AI 情資 | 無（可與 M8 平行） | `V24__vulnerable_surface.sql`、`internal/surface/`、`internal/ai/`、`contracts/openapi.yaml` | 公開 AI 僅讀公開公告，輸出結構化功能面／符號／條件與出處；缺乏依據時標示「功能面資訊不足」；AI 停用時不影響比對（V2-02 前半） | 已完成 |
| **T20 受控分析代理派發、回報與快取** | M9 | 分析引擎 | T18、T19 | `V25__code_usage_analysis.sql`、`internal/reachability/`、`contracts/openapi.yaml` | 針對正式環境高危命中自動排程、中低風險支援手動觸發；實作快取鍵去重、受控代理派發與結果驗簽、逾時／無座標降級為「無法判定」（V2-02～V2-06） | 已完成 |
| **T21 人工確認降級與單一證據鏈 API** | M9 | 漏洞治理 | T20 | `internal/reachability/`、`internal/alerts/`、`internal/exposure/`、`contracts/openapi.yaml` | 支援一鍵確認「未發現使用」排除／降級或覆寫為「確認使用」（寫入稽核）；查詢介面整合「相依路徑 → 程式碼呼叫點」證據鏈（V2-03、V2-04） | 已完成 |
| **T22 三層聚焦總覽改版** | M10 | 全端開發 | T16、T17、T20 | `V26__severity_and_overview_indexes.sql`、`internal/overview/`、`apps/web/src/OverviewPage.vue` 與總覽子元件 | 實作單行健康狀態燈、第一層風險篩減漏斗＋分數分布條（可點擊篩選）、第二層 2:1 行動區（含程式碼使用判定排序）、第三層精簡情資動態（V2-09） | 已完成 |
| **T23 兩段式影響評估報告與匯出** | M10 | 全端開發 | T17、T21 | `apps/web/src/VulnerabilityDetailPage.vue`、`AlertDetailPage.vue`、報告匯出端點 | CVE 詳情與告警詳情統一為「區塊一：版本與部署影響」＋「區塊二：功能面與程式碼使用分析（含證據鏈與一鍵確認）」；支援 Markdown／PDF 匯出（V2-02～V2-05、V2-08） | 已完成 |
| **T24 VEX 輸出與第二版端到端驗收** | M11 | QA 與整合 | T22、T23 | `internal/reachability/vex.go`、`deploy/tests/`、UI 回歸與 `verify.py` | 支援 OpenVEX／CycloneDX VEX 匯出；全數通過 V2-01～V2-10、Go 測試（含 `TEST_TEMPLATE`）、Vue 測試／建置、獨立 UI 回歸（7 種解析度）與安全檢查 | 已完成（VEX 與 V2-01～V2-10 端到端驗收整合） |

## 開發與驗收共同規則

1. **契約與遷移同步**：任何 HTTP 路徑或欄位異動必須同步更新 [contracts/openapi.yaml](../../../contracts/openapi.yaml)、Go 後端與 Vue 前端；新增 `V23`～`V26` 遷移必須同步更新 [schema](../../../services/server/internal/platform/http.go) 並保留 `V19` 空號。
2. **測試環境隔離**：所有測試產物、快取、截圖（`SCREENS`）與 Docker 持久化目錄一律置於 `~/workspace/` 下（例如 `~/workspace/tests/pointer/<task>/`），不可寫入專案來源目錄或 `/tmp`。
3. **平行推進建議**：開工初期 `T16`（左側欄 UI）、`T17`（分數分級）、`T18`（Husky SBOM API）與 `T19`（公開功能面萃取）彼此無硬性依賴，可由多個 Agent 或分批依序推進，每完成一個里程碑即獨立驗證並安全提交。
