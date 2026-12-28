# Pointer 開發交接

## 第二版開工指引（M7 ～ M11｜兩階段影響分析、三層總覽與左側欄改版）

第二版產品規格、領域詞彙、架構決策（[ADR-0011](adr/0011-two-stage-impact-and-controlled-code-analysis.md)）、[DESIGN.md v2.0.0](../DESIGN.md) 與分批實作計畫皆已定版，可直接依里程碑開工：

### 必讀文件（開工前依序閱讀）
1. [GLOSSARY.md](../GLOSSARY.md)：已補齊「受影響功能面、程式碼使用判定、原始碼座標、受控分析代理、影響評估報告」與 CVSS 四級嚴重度（輕／中／重／嚴重）。
2. [第二版規格](requirements/v2-spec.md)：兩段式影響分析與報告、分數分級規範、三層聚焦總覽、Husky CI/CD 推送與驗收案例 `V2-01`～`V2-10`。
3. [第二版系統機制與架構流程圖](architecture/v2-mechanisms.md)：端到端資料流、狀態機、受控代理循序圖、Flyway `V23`～`V26` 設計與 OpenAPI 契約異動清單。
4. [第二版開發計畫與分工任務](v2-implementation-plan.md)：里程碑 `M7`～`M11` 與任務卡 `T16`～`T24`。
5. [DESIGN.md](../DESIGN.md)（`2.0.0`，`navigation-pattern: sidebar`）：對齊 Whippet／Husky 的 DogStack 左側欄版型、三層總覽、分數標籤與 WCAG 2.2 AA 驗收標準。

### 建議開工順序（分批交付）
1. **第一批（M7｜`T16`～`T17`）**：先將前端頁框切換為 DogStack 左側欄版型（參考同產品線 [DESIGN.md](../DESIGN.md) `2.0.0`），並全站統一明確 CVSS 分數＋「輕／中／重／嚴重＋立即處理」呈現與 `unlisted is unknown` 未知標註。完成後跑 `npm test --prefix apps/web`、`npm run build --prefix apps/web` 與 `deploy/tests/ui-alignment.mjs`（所有測試環境與 `SCREENS` 置於 `~/workspace/` 下）。
2. **第二批（M8｜`T18`）**：實作 `V23` 遷移、服務層級 CI Token 與 `POST /api/v1/services/{id}/sboms/ingest`（對接 Husky plugin 推送 SBOM 與 `repoUrl`/`commitSha` 原始碼座標），同步更新 `contracts/openapi.yaml` 與 `services/server/internal/platform/http.go`。
3. **第三批（M9｜`T19`～`T21`）**：新增 `V24`～`V25` 遷移、`internal/surface/`（公開 AI 功能面萃取）與 `internal/reachability/`（受控代理派發／回報、快取去重、人工一鍵確認與單一證據鏈 API）。
4. **第四批（M10｜`T22`～`T23`）**：新增 `V26` 索引遷移，完成三層聚焦總覽（漏斗＋分數分布／2:1 今日行動／情資動態）與 CVE／告警兩段式影響報告及 Markdown／PDF 匯出。
5. **第五批（M11｜`T24`）**：實作 OpenVEX／CycloneDX VEX 匯出並完成 `V2-01`～`V2-10` 端到端驗收與多解析度 UI 回歸。

### 開發與提交紅線
- HTTP 契約異動同步更新 [contracts/openapi.yaml](../contracts/openapi.yaml)、Go 與 Vue；新增 `V23`～`V26` 遷移同步更新 [schema](../services/server/internal/platform/http.go)，保留 `V19` 空號。
- 測試與建置產物、快取、Docker 持久化目錄與截圖一律放在 `~/workspace/` 下，不寫入專案目錄或 `/tmp`。
- 每次建立 Git commit 前必須執行 `smart-commit` 機密掃描與 Conventional Commits 規範。

---

## 第一版發布續辦事項（M6 既有進度，保留追蹤）

**M6 進行中，尚不可發布。** [T15 候選版 `cf02702`](tasks.md#t15) 四種部署功能驗收通過，參考負載未通過。該節保留測量結果、未修正項目與本機證據位置。

[12 月 27 日清單與比對調整](tasks.md#quality-20261227)已縮小單份清冊的候選查詢範圍。局部測量無法解釋 T15 的全部差異，重測時分開記錄清冊載入、公告重評及派送。

1. **重測負載。** 上次主機平均只有 14.5% 閒置。用 `iostat -w 60 -c 2` 確認閒置達 80% 後，在 `~/workspace/worktrees/pointer/` 下的工作樹依[驗收手冊](../deploy/README.md#重跑驗收)執行 `LOAD=1 bash deploy/check.sh T16`，預留約 70 分鐘，避免同時跑其他驗收。記錄實際受測版次與映像。
2. **判讀差異。** 依[負載目標](requirements/release.md#容量與時間目標)逐項核對，並與[前版結果](tasks.md#r10-完整重驗)比較。若閒置時仍未達標，優先查載入階段的 1,000 份清冊比對，耗時從 353 秒增至 1,437 秒。退化原因尚未確認。
3. **補齊發布證據。** 依[上線驗收表](requirements/release.md#發布條件與證據)核對同一候選版，包含來源直連與企業代理、OIDC、授權收件端、AI 端點、公司隔離環境、正式規模還原及映像弱點裁決。缺少實機條件者維持未驗證。
4. **遷移空間待測。** V15 回填需要額外磁碟空間，V16～V22 的正式規模遷移耗時待實測。見[升級手冊](../deploy/README.md#從-v15-升級到-v22)。（註：原「公告未涵蓋版本」懸案已於第二版規格定案為維持不建告警並標註「版本範圍不明（未知）」。）
