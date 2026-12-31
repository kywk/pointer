# Pointer 開發交接

## 優先開工｜資安與部署

**M24 仍暫緩發布。** [M21～M24](../devlog/hardening-waves.md) 已合流，本機驗收見[任務紀錄](../devlog/tasks.md#m21-m24)。正式資格以[上線驗收表](../../requirements/release.md)為準。下一步由發布負責人凍結單一候選，依[正式覆核](../../guides/security-acceptance.md#正式覆核)補齊同版雙站 R01～11。

1. **升級前**依[分帳程序](../../../deploy/postgres-bootstrap.md)處理舊庫。全新隨附庫才會在初始化時建立三帳。既有 RHEL 清冊需重匯以解析發行版，核對重評結果。V32 不回填舊派送時間。依[監測指南](../../../deploy/monitor.md)授予收集角色必要欄位，接上三份獨立來源檔、失聯通報與備援值班。
2. **交付與安全**在空白異機驗載入，完成核准的 Trivy 與 KEV 裁決、必要 PR 檢查、簽署配送與企業端實測。依[原件核對](../../../deploy/evidence.md)複驗雙站資料並人工覆核。R11 歷史弱點尚待裁決。
3. **受管試行**依[主機手冊](../../../deploy/trust/README.md)更新維護收據。外部庫須提供同一實例在最近五分鐘內取得的容量樣本。由獨立人員驗證實際中斷、保留鎖、異機復原、正式規模升級、稽核和人工開流。直接 apply 限隔離診斷。
4. **R10** 仍未通過。見下方 M6，使用 32 GiB 參考機與獨立壓測端，另核對授權收件端的實際請求。

僅本機提交，未授權發布、推送、公開議題或標籤。部署 LabMasa 前先讀主機 /nfs/src/AGENTS.md。

## Husky 整合｜M15

M12～M15 導入的修復歷程自 V31 起可用。使用[整合指南](../../guides/ci-cd-and-agent-integration.md)與[四棧範例](../../../integrations/husky/README.md)。本機四種部署已通過，最後的空陣列修正另經 Go 全套與 Vue 渲染驗證。自動回填預設關閉。正式啟用前依 [HP12](../../guides/husky-acceptance.md#hp12) 在目標環境演練備份與還原，核對部署時間、產物摘要和既有告警。

**Husky 實機未驗證。** 依 [H1～H7](../../requirements/husky-plugin-contract.md) 核對 Runner 與授權傳檔。現有 manifest 只準備附件，H4、H5 需獨立授權上傳步驟。

詳見[實作計畫](../devlog/husky-implementation-plan.md)、[HP01～12](../../requirements/husky-spec.md)、[任務紀錄](../devlog/tasks.md#husky-m15)。Husky 僅供唯讀核對。Pointer 本機驗收不代表 Husky 實機或正式發布通過。

## 目前狀態

- **第二版（M7～M11｜`T16`～`T24`）已完成**：DogStack 左側欄、統一 CVSS 四級嚴重度、服務層級 CI/CD SBOM 推送、受影響功能面萃取、受控程式碼使用分析、三層聚焦總覽、兩段式 Markdown／PDF 影響報告與 OpenVEX／CycloneDX VEX 匯出均已合併至 `main`，並完成 `V2-01`～`V2-10` 端到端驗收（詳見[第二版實作計畫](../devlog/v2-implementation-plan.md)）。
- **資料庫遷移**：目前最新為 `V32`（保留 `V19` 空號）。`V29`～`V31` 分別加入部署產物、環境分類與修復歷程。`V32` 加入首次實際派送的時間證據。
- **2026-12-30 全面調校**：相依套件升級、前端載入與清單行為、總覽與搜尋查詢。測量見[任務紀錄](../devlog/tasks.md#polish-20261230)。四種部署的端到端驗收通過，未跑參考負載。
- **M6 實機發布驗證仍進行中，尚不可正式部署。** 下方 M6 缺口併入 M24 追蹤，正式狀態以[上線驗收表](../../requirements/release.md)為準。

---

## 第一版／第二版發布續辦事項（M6）

[T15 候選版 `cf02702`](../devlog/tasks.md#t15) 四種部署功能驗收通過，參考負載未通過。該節保留測量結果、未修正項目與本機證據位置。本次已在 `V27` 與 `matching`／`pgxpool` 修正 1,000 份清冊比對瓶頸，待閒置主機重測確認。

1. **重測負載。** 上次主機平均只有 14.5% 閒置。用 `iostat -w 60 -c 2` 確認閒置達 80% 後，在 `~/workspace/worktrees/pointer/` 下的工作樹依[驗收手冊](../../../deploy/README.md#重跑驗收)與[分機指南](../../../deploy/tests/load/README.md)執行 `LOAD=1 LOAD_SSH=load-reader bash deploy/check.sh M6-load`，預留約 70 分鐘，避免同時跑其他驗收。記錄實際受測版次、映像，並分開記錄清冊載入、公告重評及派送耗時。
2. **判讀差異。** 依[負載目標](../../requirements/release.md#容量與時間目標)逐項核對，並與[前版結果](../devlog/tasks.md#r10-完整重驗)比較，確認 1,000 份清冊比對耗時是否回到目標區間。
3. **補齊發布證據。** 依[上線驗收表](../../requirements/release.md#發布條件與證據)核對同一候選版，包含來源直連與企業代理、OIDC、授權收件端、AI 端點、受控分析代理實機連線、公司隔離環境、正式規模還原及映像弱點裁決。缺少實機條件者維持未驗證。
4. **無障礙實測。** 使用螢幕閱讀器核對頁面標題、導覽及焦點移動。
5. **遷移空間待測。** V15 回填需要額外磁碟空間，V16～V32 的正式規模遷移耗時待實測。見[升級手冊](../../../deploy/README.md#從-v15-升級到-v22)。
