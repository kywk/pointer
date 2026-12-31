# Pointer 開發交接

## 下一位 Agent 從這裡開始｜Husky 整合 M12～M15

需求已確認，文件已定案，程式尚未開工。**先交付 M12 的 T25、T26**。工作範圍限 Pointer，Husky 僅唯讀核對。無須等 Husky 改版或 M6 負載重測。

1. 先讀根目錄 [AGENTS.md](../../../AGENTS.md) 與指定規則，再讀[功能規格與驗收案例](../../requirements/husky-spec.md)、[架構流程與資料模型](../../architecture/husky-mechanisms.md)、[分批計畫與分工](../devlog/husky-implementation-plan.md)。對外整合邊界見 [ADR-0013](../../adr/0013-husky-sbom-delivery.md) 及[給 Husky 的獨立核對表](../../requirements/husky-plugin-contract.md)。
2. 核對 git 狀態、[現有 OpenAPI](../../../contracts/openapi.yaml)、[CI/CD 指南](../../guides/ci-cd-and-agent-integration.md) 與 inventory/ingest_test.go。先用既有權杖和上傳端點跑通 Spring Boot 範例。現行 jobs 查詢僅接受 Session，勿把 202 當作處理完成。
3. 每批依計畫驗收，將證據追加至[任務紀錄](../devlog/tasks.md)，在此更新下一項、尚未驗證及阻塞。保留以下 M6 續辦事項。不得因本機範例成功而宣告 Husky 實機或正式發布通過。

## 目前狀態

- **第二版（M7～M11｜`T16`～`T24`）已完成**：DogStack 左側欄、統一 CVSS 四級嚴重度、服務層級 CI/CD SBOM 推送、受影響功能面萃取、受控程式碼使用分析、三層聚焦總覽、兩段式 Markdown／PDF 影響報告與 OpenVEX／CycloneDX VEX 匯出均已合併至 `main`，並完成 `V2-01`～`V2-10` 端到端驗收（詳見[第二版實作計畫](../devlog/v2-implementation-plan.md)）。
- **資料庫遷移**：目前最新為 `V28`（保留 `V19` 空號）。`V28` 加速團隊元件清單。
- **2026-12-30 全面調校**：相依套件升級、前端載入與清單行為、總覽與搜尋查詢。測量見[任務紀錄](../devlog/tasks.md#polish-20261230)。四種部署的端到端驗收通過，未跑參考負載。
- **M6 實機發布驗證仍進行中，尚不可正式部署。** 下方為唯一尚未結案的發布續辦事項。

---

## 第一版／第二版發布續辦事項（M6）

[T15 候選版 `cf02702`](../devlog/tasks.md#t15) 四種部署功能驗收通過，參考負載未通過。該節保留測量結果、未修正項目與本機證據位置。本次已在 `V27` 與 `matching`／`pgxpool` 修正 1,000 份清冊比對瓶頸，待閒置主機重測確認。

1. **重測負載。** 上次主機平均只有 14.5% 閒置。用 `iostat -w 60 -c 2` 確認閒置達 80% 後，在 `~/workspace/worktrees/pointer/` 下的工作樹依[驗收手冊](../../../deploy/README.md#重跑驗收)執行 `LOAD=1 bash deploy/check.sh M6-load`，預留約 70 分鐘，避免同時跑其他驗收。記錄實際受測版次、映像，並分開記錄清冊載入、公告重評及派送耗時。
2. **判讀差異。** 依[負載目標](../../requirements/release.md#容量與時間目標)逐項核對，並與[前版結果](../devlog/tasks.md#r10-完整重驗)比較，確認 1,000 份清冊比對耗時是否回到目標區間。
3. **補齊發布證據。** 依[上線驗收表](../../requirements/release.md#發布條件與證據)核對同一候選版，包含來源直連與企業代理、OIDC、授權收件端、AI 端點、受控分析代理實機連線、公司隔離環境、正式規模還原及映像弱點裁決。缺少實機條件者維持未驗證。
4. **遷移空間待測。** V15 回填需要額外磁碟空間，V16～V28 的正式規模遷移耗時待實測。見[升級手冊](../../../deploy/README.md#從-v15-升級到-v22)。
