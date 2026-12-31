# Pointer 清冊 CLI

在受控的 CI 工作區使用 Python 3.11 以上版本，只需標準函式庫。將本目錄複製到隔離測試目錄，排除 `local/`，並將暫存與快取指向該處。以下命令在副本內執行。每個服務、每次建置使用獨立設定及新的輸出目錄。

## Spring Boot 範例

`spring/bom.cdx.json` 是固定測資，包含 spring-boot 3.3.0 和間接依賴 spring-core 6.1.8。測試用的映像摘要與提交識別碼均為示例值。實際使用時由可信 CI 產生 config.json，填入已核准的 HTTPS API、服務 ID、憑證環境變數名稱、同次建置的來源座標、預期依賴及清冊 SHA-256。範例支援 HTTPS 儲存庫與小寫提交雜湊。只有容器映像才填 imageDigest。來源目錄相對於設定檔，清冊相對於來源目錄。掛載唯讀來源，禁止附件修改設定與 CLI。

```sh
cp config.example.json config.json
python3 -I -B pointer.py validate config.json check-42
python3 -I -B pointer.py prepare config.json orders-42
```

validate 僅檢查既有清冊，可省略。prepare 保留原始 1.6／1.7 位元組、build.json 和 result.json。檢查涵蓋結構、建置座標衝突、元件版本、PURL 與設定指定的已知依賴，未做完整 JSON Schema 或實際 JAR 涵蓋率驗證。輸入清冊須先由 CI 確認不含密鑰。

僅當檔案不存在時，prepare 才呼叫 PATH 中的 cdxgen 11.11.0 補產 Java 1.6 清冊。請用隔離、禁外連、無憑證的產生環境，提供受控工具鏈與已解析的依賴。補產失敗或依賴不足時停止。將 prepare 標準輸出的 sbomSha256 經可信 CI 輸出傳入上傳步驟的 POINTER_GENERATED_SHA256，勿從待驗附件取得。

## 上傳與續查

只在授權步驟注入 tokenEnv 指定的服務權杖。內部 CA 可用 SSL_CERT_FILE。CLI 不跟隨重新導向，忽略回應中的 Location。CI 將此步驟設為允許失敗，保留受限存取的輸出以供補送。

```sh
python3 -I -B pointer.py upload config.json orders-42 --timeout 60
# 已知 jobId 時只查詢，例如 8
python3 -I -B pointer.py poll config.json orders-42 8 --timeout 60
```

- upload 驗證附件後傳送 multipart，先保存 202 的識別碼，再查詢同服務的工作。外部 buildId 在 build.json，result.json 的 buildId 是 Pointer 數字編號。
- 連線失敗、408、429、5xx 共最多重試三次。若未取得受理回應，用原設定及原目錄重跑 upload。401、403、409 先查授權或建置衝突。
- 已受理後逾時用原權杖身分及 jobId 續查。404／405／501 記為 poll_unavailable，可能是舊服務或工作不可見。保留最後已知狀態。failed 統一顯示 ingest_failed，不回印伺服器文字或任意錯誤碼。completed 只代表匯入完成。成功回傳 0，有 reason 時回傳 1。
- 在隔離副本執行 `python3 -B -m unittest -v`。mock 只監聽本機隨機埠，測試替換 HTTPS 連線與 cdxgen，未涵蓋 TLS、實際補產及 Pointer 授權。

## 產物與部署

非容器建置在 build 中以 artifactType（jar、war、archive、package、binary）及 artifactDigest 取代 imageDigest。由可信建置步驟對實際交付檔案計算 SHA-256，寫成 sha256: 加 64 位小寫十六進位。容器可沿用 imageDigest 或使用 image 類型，雙寫須一致。

只在 CD 成功後執行。另備 cd.json，包含 schemaVersion、api、serviceId、environment、cdTokenEnv（服務與環境專用的 CD 憑證環境變數名稱）。在每次部署的獨立目錄放入可信上游提供的 deployment.json，使用 OpenAPI DeploymentEvent 或 DeploymentSnapshot 原始請求格式。依實際證據擇一執行。

```sh
python3 -I -B pointer.py event cd.json rollout-42
python3 -I -B pointer.py snapshot cd.json observation-43
```

deployedAt 放在事件或各快照成員，未知時省略。只有涵蓋全部版本與數量才填 complete=true。保留原檔及 result.json，補送時沿用原始內容與識別碼。reported 表示已收件，state 為 partial 或 unconfirmed 時仍須查核。
