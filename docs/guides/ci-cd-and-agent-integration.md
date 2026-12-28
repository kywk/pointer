# CI/CD 與受控分析代理整合指南

[English](ci-cd-and-agent-integration.en.md) | **繁體中文**

本指南說明如何串接 Pointer 第二版的三大外部整合介面：CI/CD 主動推送 SBOM（對接 Husky Plugin）、CD 部署快照回報，以及受控分析代理（第二階段程式碼使用分析）與 VEX 輸出。完整 API 欄位以 [contracts/openapi.yaml](../../contracts/openapi.yaml) 為準。

---

## 1. CI/CD 主動推送 SBOM（服務層級 Token）

### 建立與輪替推送權杖

1. 具備服務管理權限的成員開啟 **軟體資產 → 該服務詳情頁 → CI/CD 推送權杖**。
2. 輸入權杖名稱與選填有效天數（1～3650 天），建立後**僅顯示一次**明文權杖，請立即存入 CI/CD Secret（如 GitHub Secrets、GitLab CI Variables、Husky Vault）。
3. 權杖僅綁定單一服務（`service_id`）且限定 `sbom:ingest` 權限，無法存取其他服務；支援一鍵輪替（舊權杖立即失效）與撤銷，全程記入稽核紀錄。

### 推送 CycloneDX 1.6／1.7 清冊與原始碼座標

端點：`POST /api/v1/services/{id}/sboms/ingest`（支援 `multipart/form-data` 或 JSON 封裝）：

```bash
curl --fail-with-body -X POST "$POINTER_URL/api/v1/services/$SERVICE_ID/sboms/ingest" \
  -H "Authorization: Bearer $POINTER_INGEST_TOKEN" \
  -F "buildId=pay-1.5.0" \
  -F "version=1.5.0" \
  -F "imageDigest=sha256:<64位小寫十六進位>" \
  -F "repoUrl=https://git.internal.example/payments/pay-api" \
  -F "commitSha=<40或64位十六進位>" \
  -F "branch=main" \
  -F "sourceProvider=gitlab" \
  -F "ingestSource=husky" \
  -F "file=@bom.cdx.json;type=application/json"
```

- `sourceProvider` 允許值：`github`、`gitlab`、`gitea`、`bitbucket`、`azure_devops`、`other`。
- `commitSha` 須為 40 或 64 位十六進位字元；提供 `repoUrl` 與 `commitSha` 後，當該建置於正式環境命中高／嚴重漏洞時，系統會自動觸發第二階段程式碼使用分析。

---

## 2. CD 部署事件與完整快照回報

1. 系統管理者至 **系統管理 → 整合憑證** 建立類型為 `CD` 的憑證（至少 32 字元無空白），限定授權服務與環境，發送格式為 `Authorization: Bearer <憑證編號>.<密鑰>`。
2. 部署開始或變更時送出部署事件，完成後送出 `complete: true` 的完整快照（唯有完整快照可證明舊版已退出正式環境）：

```bash
curl --fail-with-body -X POST "$POINTER_URL/api/v1/services/$SERVICE_ID/deployments/snapshots" \
  -H "Authorization: Bearer $POINTER_CD_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "snapshotId": "rollout-20261229-01",
    "environment": "production",
    "observedAt": "2026-12-29T01:00:00Z",
    "complete": true,
    "members": [
      {"buildId": "pay-1.5.0", "imageDigest": "sha256:<64位十六進位>", "count": 10}
    ]
  }'
```

- 若正式環境名稱非 `production`／`prod`，請於部署環境變數 `PRODUCTION_ENVIRONMENTS` 設定。

---

## 3. 受控分析代理（第二階段程式碼使用分析）

受控分析代理部署於企業內網受控環境，以唯讀權限存取授權儲存庫，檢查第一階段確認命中的漏洞功能面是否實際被程式碼呼叫。

### 設定步驟（僅系統管理者）

1. **內網白名單**：若代理位於內網主機，先將其主機名稱加入環境變數 `SOURCE_INTERNAL_HOSTS`（僅接受 HTTPS 端點）。
2. **建立獨立憑證**：於 **系統管理 → 整合憑證** 建立兩把類型為 `AGENT` 的高熵密鑰（至少 32 字元無空白）：
   - **派發憑證（`credentialId`）**：Pointer 派發分析工作給代理時使用。
   - **回呼憑證（`callbackCredentialId`）**：代理回傳分析結果至 Pointer 時使用（兩者分開保管，獨立輪替）。
3. **啟用代理設定**：開啟 **系統管理 → 程式碼分析代理（`/code-analysis`）**，選擇模式：
   - `off`：停用（預設；第二階段顯示「無法判定：受控分析代理未啟用」，不影響第一階段通報）。
   - `webhook`：填寫代理 HTTPS 派發端點、派發與回呼憑證及逾時秒數（`30`～`7200` 秒）。
   - `corgi`：填寫 Corgi 閘道網址、專案名稱、代理名稱、派發與回呼憑證及逾時秒數。

### 任務狀態機與回呼契約

- 任務狀態流轉：`queued → dispatched → running → succeeded | failed | timed_out | cancelled`。
- 代理完成分析後，以回呼憑證呼叫 `POST /api/v1/internal/analysis-jobs/{id}/result`，回傳判定（`used`、`possibly_used`、`not_used`、`undetermined`）、信心分數、搜尋範圍與單一證據鏈（`dependencyPath → callSites`）。
- 任何代理異常、逾時或缺少座標皆標示為 `undetermined`，**絕不視為不受影響**；AI 研判 `not_used` 須由授權成員於告警／CVE 詳情頁人工確認選擇「排除（`exclude`）」或「降級追蹤（`downgrade`）」。

---

## 4. 下游 VEX 消費（OpenVEX／CycloneDX VEX）

授權成員可於**服務詳情頁**或**告警詳情頁**匯出服務層級 VEX，或透過 API 下載：

- OpenVEX：`GET /api/v1/services/{id}/vex?format=openvex`（可選 `&buildId=<id>`）
- CycloneDX VEX：`GET /api/v1/services/{id}/vex?format=cyclonedx`

安全規則：僅有「第一階段確認不受影響」或「第二階段經人工確認 `not_used`＋`exclude`（含完整審查者、時間與理由）」的項目會輸出 `not_affected`；其餘確認命中項目（含未經人工確認之 AI `not_used`、降級追蹤、無法判定）一律維持 `affected`／`exploitable`。
