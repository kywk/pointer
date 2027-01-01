# CI/CD 與受控分析代理整合指南

[English](../en/guides/ci-cd-and-agent-integration.md) | 繁體中文

從 [CLI 與範例](../../integrations/husky/README.zh-TW.md)開始。以下命令在隔離副本的 `integrations/husky/` 執行，使用 Python 3.11 以上版本。範例網址、ID、時間與摘要須換成當次作業的真實資料。另見 [OpenAPI](../../contracts/openapi.yaml) 與 [HP01～12 重跑索引](husky-acceptance.md)。

## 1. 建置成功後推送清冊

### 服務與 Husky 設定

1. 在軟體資產預建服務。服務管理者從服務詳情複製 API 網址、服務 ID 和設定範例，建立 CI/CD 推送權杖（`sbom:ingest`）。將僅顯示一次的明文存入機密管理工具。輪替或撤銷後舊值失效，核對稽核紀錄並更新別名指向。
2. 同一儲存庫的每個來源目錄各配一組設定、服務 ID 和權杖別名，每次建置使用新輸出目錄。由受信任的 CI 設定目的地與別名，唯讀掛載同次原始碼及產物。禁止把密鑰寫入參數、設定、日誌或附件，也不得把公司資料送到公開 AI 或掃描服務。
3. 依 [H1～H7](../requirements/husky-plugin-contract.md) 分設 CI 與 CD 成功後的步驟，外掛失敗獨立告警，保留原流程結果。範例使用 `pipeline.succeeded`、`deployment.succeeded` 與 `onError=continue`。README 核對的 Husky 版本限制容器外連，代理只送識別資訊，無法直接注入 CLI 密鑰。保留受限附件，由獲准連線的獨立步驟用可信設定重新驗證並上傳。確認能傳檔、注入別名及取回回應後才啟用自動交付。重跑外掛不重新部署。

範例 `plugin.yaml` 的工作是 prepare。將受信任的 `config.json` 和對應來源子目錄放在 `/husky/artifacts/`，取回 `/husky/output/ci/` 的三個檔案。依 README 核對核准映像與掛載。四棧設定用 `config.example.yaml`（Spring）及 `config.{vue,node,go}.json`，維持 JSON 語法。Spring 補產另需指定同次建置的 `jar` 路徑。

### 準備與上傳

以下可用內附 Spring Boot 測資練習。正式使用時在複製後、執行前填妥 [config.json 範本](../../integrations/husky/config.example.json)。

```sh
cp config.example.json config.json
python3 -I -B pointer.py validate config.json check-42
python3 -I -B pointer.py prepare config.json orders-42
```

- `api` 使用 HTTPS 並以 `/api/v1` 結尾。`source` 相對於設定檔，`sbom` 相對於來源目錄。`expected` 列已知依賴的完整 PURL 與版本，既有清冊另填 `sbomSha256`。
- `build` 帶外部字串 `buildId`、`version`、HTTPS `repoUrl`、`branch`、40 或 64 位小寫十六進位 `commitSha` 與 `sourceProvider`（`github/gitlab/gitea/bitbucket/azure_devops/other`）。同 SHA 重建不同產物要換建置名稱。映像沿用 `imageDigest`，或提供 `artifactType`（`image/jar/war/archive/package/binary`）與 `artifactDigest`（實際交付產物的 `sha256:` 加 64 位小寫十六進位）。僅映像可雙寫且摘要須一致。
- `validate` 只檢查既有清冊，可省略。`prepare` 沿用 CycloneDX JSON 1.6／1.7，缺檔才以固定版 cdxgen 補產 1.6。產生環境不注入憑證，先備妥離線依賴。錯版、來源不符或缺依賴時停止，查明原因後換新目錄重做。補產時將標準輸出的 `sbomSha256` 經可信 CI 通道交給上傳步驟的 `POINTER_GENERATED_SHA256`。

僅在授權上傳與續查步驟注入 `tokenEnv` 指定的權杖，內部 CA 可用 `SSL_CERT_FILE`。上傳端重新核對 `bom.cdx.json` 與 `build.json`，以 multipart 呼叫 `POST /api/v1/services/{id}/sboms/ingest`。直接串接時用 Bearer 推送權杖、固定的 `Idempotency-Key`，將 build 各欄、`ingestSource=husky` 和 `file` 分欄傳送，也可用 JSON 封裝。

```sh
python3 -I -B pointer.py upload config.json orders-42 --timeout 60
```

### 追蹤與補送

[Plugin API 對照表](../../integrations/husky/README.zh-TW.md#api-與重送)列出本文上限與重送識別碼。外掛準備附件的期限為 300 秒。獨立 upload 預設 60 秒，含 POST 及後續輪詢，整次命令共用三次額外重試。受理後立即查詢，未完成時隔一秒再查。

逐步保存 `result.json`，後續命令會更新同名檔。記下階段、狀態、重試次數、原因與識別碼。

| 觀察 | 處置 |
|---|---|
| 未收到 202 | 斷線、408、429、5xx 在期限內最多額外重試三次，遵守 Retry-After。仍失敗時重新取憑證，用原設定及原目錄再跑 upload，保留原始位元組與 `Idempotency-Key`。401／403 查授權，409 查建置或識別碼衝突，勿強制覆寫。 |
| 202，`accepted` 或 `processing` | upload 自動查 `GET /api/v1/services/{id}/sboms/ingest/jobs/{jobId}`。逾時用同服務、原有效權杖及實際工作編號續查，例如 `python3 -I -B pointer.py poll config.json orders-42 8 --timeout 60`。 |
| `poll_unavailable` | 可能是舊版或工作不可見。保留受理證據，由授權人員登入查工作。Location 指向的一般 jobs 需要 Session。 |
| `failed` 或 `completed` | 前者查工作錯誤，修正後若清冊內容改變須重新 prepare 取得新鍵。後者只代表匯入完成，另查服務頁比對進度與缺口。 |

## 2. 部署、修復與回復

### 設定環境並回報實況

服務管理者以登入身分從服務頁查環境分類。未指定時繼承 `PRODUCTION_ENVIRONMENTS`。直接操作 `GET/PUT /api/v1/services/{id}/environments` 時，PUT 帶 Origin、CSRF、`name`、`production` 和 `version`（新增 0，修改用目前值）。409 時重讀再確認。降為非正式時查核未結案件，CD 不可變更分類。

系統管理者在整合憑證建立限服務與環境的 CD 憑證（密鑰至少 32 字元、無空白）。將 `編號.密鑰` 注入 `cdTokenEnv` 指定的變數。另存 `cd.json`。

```json
{
  "schemaVersion": 1,
  "api": "https://pointer.example.org/api/v1",
  "serviceId": 1,
  "environment": "production",
  "cdTokenEnv": "POINTER_ORDERS_PROD_CD"
}
```

只在部署成功後回報實況。等待核准或失敗時保留原線上狀態。每次在獨立目錄放入上游的 `deployment.json`，使用 CI 外部建置名稱（202 的 `buildName`，勿用數字 `buildId`）及相同產物摘要。

- 只有事件時，提供 `eventId`、`environment`、`observedAt`、`action`（`deploy/rollback/remove`）、`buildId` 和產物，執行 `python3 -I -B pointer.py event cd.json rollout-42`。單一事件無法證明舊版已退出。
- 有各版本台數時，只有涵蓋全部執行個體才填 `complete: true`。實際完成時間 `deployedAt` 放在事件或各成員，未知就省略，不得晚於觀測時間 `observedAt`。以下為 `observation-43/deployment.json`。

```json
{
  "snapshotId": "orders-prod-43",
  "environment": "production",
  "observedAt": "2026-12-29T01:00:00Z",
  "complete": true,
  "members": [{
    "buildId": "orders-42",
    "imageDigest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "deployedAt": "2026-12-29T00:58:00Z",
    "count": 10
  }]
}
```

```sh
python3 -I -B pointer.py snapshot cd.json observation-43
```

兩命令使用 CD Bearer 憑證，分別 POST 至服務下的 `deployments/events`、`deployments/snapshots`。補送沿用原檔和原 ID。看到 `reported` 時以 `reportId` 追查，`partial`、`unconfirmed` 要查缺件。若 CD 先到，補齊清冊後對照服務頁最新建置與各環境有效版本、台數、SHA、摘要及時間。

### 追蹤正式環境告警

在告警詳情或以授權 Session 查 `GET /api/v1/alerts/{id}/remediations`，逐頁比對修復前後建置、提交 SHA、清冊修訂、元件 PURL 與版本、部署證據、生效時間及記錄時間。核對原通報與後續失效原因。環境已解除命中（`standing=cleared`）和案件已修復待驗證（`state=fixed`）是兩個判斷。

開啟自動回填後，仍跑 2 台舊版和 8 台新版就維持命中。完整快照只剩 10 台新版，且所有替代產物與清冊相符、能確定最後舊版退出時間、比對已完成並明確排除原命中元件的所有版本時，才可追加修復證據。一般未結案轉待驗證，保留人工處理與審核。缺件、套件消失、公告未涵蓋、時間不明或證據衝突時先補件重評，不能靠 AI 或 UAT 更新結案。

人工驗證時重新核對最新證據，依阻擋原因處理。真實回滾須送較新的部署事實，再次命中時查原案恢復處理或結案後的關聯新案。保留舊歷程與通報。

### HP12 從 V28 升級與回復

1. 依[部署手冊](../../deploy/README.zh-TW.md)封鎖流量與寫入，停 web、API 和分離的 worker。保存舊版映像、設定、遷移檔並另管主金鑰。執行 `pointer_compose exec -T backup /bin/sh /backup.sh now`，確認校驗檔、異機副本及空庫試還原，再升級。
2. API 與 worker 維持 `AUTO_REMEDIATION=false`（預設關閉）。執行候選版遷移至 V32、核對就緒及心跳，依 [HP12](husky-acceptance.md#hp12) 重放舊請求、比對舊案及稽核、試走人工流程。先試送一個測試服務，對照人工判定後才在核准範圍設為 `true` 並重建相關程序。這是程序設定，勿假設只影響試送服務。
3. 異常時先關閉自動回填並讓設定生效，既有修復紀錄仍須檢查失效與回滾。再停派相關外掛，保留補送資料與人工流程。若須退回舊程式，停止寫入並確認遷移已停，保留原庫。依[備份與復原](backup-and-recovery.md)在新空庫以舊版檔案、相容備份及原主金鑰執行 restore、migrate、recover，核對通知及中斷後異動再切流。禁止刪遷移降版。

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
