# Husky Plugin 能力核對與擴充契約

供 Husky 維護者逐項核對。下列是 Pointer 範例所需的通用能力與驗收情境，欄位名稱代表資料語意，並非已發布的 Husky manifest 語法。已有對等設定時請記錄對應方式，只補缺少的能力。Husky 核心無須辨識 CycloneDX、CVE 或 Pointer 專屬端點。資料交換細節見 [Pointer 整合機制](../architecture/husky-mechanisms.md)。

## 透過設定提供的能力

| 編號 | 能力 | 在 Husky 的驗收方式 |
|---|---|---|
| H1 | 設定觸發階段、成功條件、步驟順序及失敗處置 | CI 成功時執行清冊工作，CD 成功時執行部署工作。重跑外掛不重做部署，外掛失敗保留原流程結果 |
| H2 | 指定工具映像、命令、參數、來源目錄、建置附件和上游輸出 | 同一儲存庫的兩個目錄可分別執行，讀取同次建置的原始碼與產物，將清冊和非機密描述檔留給後續步驟 |
| H3 | 注入可追溯的事件資料，或掛載同等的 CI/CD 證據檔 | 建置提供 repoUrl、branch、commitSha、buildId、version、產物類型及摘要。重試沿用原建置資料，分支移動不改變來源 |
| H4 | 可設定目的地、請求方式、標頭、檔案或 JSON 本文及回應處理 | 授權外掛執行通用上傳 CLI，或由代理等效送出。可傳送實際清冊、冪等鍵與部署 JSON，取得 HTTP 狀態、Location 與錯誤碼 |
| H5 | 依工作、服務及環境綁定憑證別名 | CI 只能使用該服務的清冊憑證，CD 只能使用獲授權環境的部署憑證。輪替不重建映像。明文不得進入 manifest、命令列、日誌或附件 |
| H6 | 接收部署系統的事件或快照資料 | 傳遞環境、部署完成時間、觀測時間、來源識別碼、完整性及各版本的 buildId、摘要與執行個體數。僅有成功事件時不得推定全部舊版已退出 |
| H7 | 保留輸出、結果與重送所需的識別碼 | 模擬回應遺失，補送使用原清冊、原冪等鍵或原 snapshotId；可分辨已接受、處理失敗及需人工介入，重送不產生第二筆部署 |

## 本機版本核對起點

2027-01-01 靜態核對 Husky `baf8ac1`。現行 [manifest](../../integrations/husky/plugin.yaml) 宣告 `artifacts: required`、`source: none`、`connections: []`。容器無外網，代理 Delivery 不含清冊本文。H4、H5 仍須[獨立授權上傳工作](../../integrations/husky/README.zh-TW.md#husky-接線順序)。H6 由 CD 提供實況，H7 要保留上傳端結果。實機通過與否另見[驗收索引](../guides/husky-acceptance.md)。

- Husky 的 `docs/api/plugin-pipelines.md` 已描述階段觸發、參數、來源與產物掛載、輸出和連線別名。先以現有設定核對 H1、H2、H5、H7。
- 核對 `internal/pluginsource/evidence.go` 取得的資訊能否完整交給外掛。H3、H6 也能由上游提供同次作業的證據檔。未取得實際部署時間時保留未知，不能拿接收時間代填。
- 本機版契約附錄記載容器無外網，外送只含執行識別資訊。對照 `internal/plugins/delivery.go` 與 Runner 的請求內容，優先確認 H4 是否已有可設定的通用傳檔或網路能力。若僅能送出識別資訊，需補足檔案傳遞或授權上傳途徑。
- 在 Husky 實機驗收前，Pointer 可用相同輸入檔獨立測試 CLI 與 API。兩邊驗收結果分開記錄。

## Pointer 接收端

每個服務的基底路徑為 `/api/v1/services/{id}`。CI 使用 `POST /sboms/ingest`，CD 使用 `POST /deployments/events` 或 `POST /deployments/snapshots`。清冊回應 202 僅表示已受理。用同服務原有效權杖查 `GET /sboms/ingest/jobs/{jobId}`。匯入完成後仍須另外確認比對狀態。既有欄位見 [OpenAPI](../../contracts/openapi.yaml)，非容器產物等增量需求見[第二版規格](v2-spec.md)。Husky 僅需提供可設定的傳輸能力，欄位轉換由 Pointer 範例負責。
