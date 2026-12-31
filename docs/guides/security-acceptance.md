# 資安與部署驗收｜SR01～16

[規格](../requirements/security-spec.md) · [機制](../architecture/security-mechanisms.md) · [實作順序](../tracking/devlog/security-implementation-plan.md) · [操作手冊](../../deploy/README.md)

SR 是開發驗收案例，R 是[發布條件](../requirements/release.md)。下表列出應取得的證據，不表示已通過。

## 重跑入口

依[本機指南](local-development.md)在已確認解析路徑的 `~/workspace/tests/pointer/<任務>/` 建立隔離副本，排除 local/、機密與既有產物，TMPDIR 指向其內的專用目錄。使用合成憑證和替身，禁止正式憑證進入測試。以下在副本根目錄執行。

```bash
set -eu
: "${TMPDIR:?先指定隔離暫存目錄}"
bash -n deploy/check.sh
sh -n deploy/backup.sh
sh -n deploy/roles.sh
python3 -B deploy/tests/release.py
```

目前涵蓋四種 Compose 靜態解析、合成 HTTPS 及發布命令替身。各批新增反例接到同一入口。需要實際容器時，先核對 Docker 主機與專用 bind mount，再用 `bash deploy/check.sh <任務>`。完整參考負載使用 `LOAD=1 bash deploy/check.sh M6-load`。正式證據須記錄受測映像，若驗收程序重建映像，先完成 T34 的同版載入模式才可採計。

## 案例矩陣

| 編號／對應 | 正例與故障操作 | 通過條件與保留證據 |
|---|---|---|
| SR01／R01、11 | 同平台同輸入連跑兩次，離線搬運後重驗。分別更動單一腳本、遷移檔、映像，另試缺件與多餘檔案 | 摘要穩定，差異可定位，無核准時不啟動。保存清單差異及命令紀錄 |
| SR02／R11 | 輸入完整 SBOM、掃描與 KEV 快照，再改為過期、缺映像、低嚴重度 KEV、失效例外及掃描器失敗 | 逐項裁決且無未處理項才通過。保存工具版、快照時間、責任人與期限 |
| SR03／R01、11 | 四拓撲跑合併檢查，提供另一候選或缺 R10 的證據索引 | 失敗阻擋合併檢查，錯版及缺件禁止正式核准。保存檢查結果與缺項清單 |
| SR04／R11 | 合成金鑰驗有效核准，再試撤銷、過期、錯主機、錯設定、信任資料倒退、試行核准用於正式 | 未通過前不得執行候選腳本。保存拒絕類別和公開指紋 |
| SR05／R01、11 | 同時啟動兩次、重播完成 ID、在遷移期間中斷後重啟 | 僅一個寫入者。已完成只讀，未決停流待查。保存操作時間線與實際套用次數 |
| SR06／R01、04 | 隨附／外部庫各配合併／分離 Worker。另模擬舊 Web、錯映像、殘留 Worker、重導、遷移逾時 | 核對執行身分、網頁、HTTPS、背景及遷移，任一不符不得開流。保存四組服務表 |
| SR07／R05、11 | 隔離庫驗三帳正常作業及受限寫入。分別測正確與錯誤 CA、名稱、掛載權限 | API 不得刪稽核，備份不得寫業務表，外部庫所有客戶端拒絕失信連線。保存角色及拒絕結果 |
| SR08／R04、05 | 兩團隊、協作服務及未授權同專案服務。驗本機 MFA、企業 OIDC 停權、撤權、CI/CD 分權與輪替 | 明記 IdP 與本機撤銷的各自生效時間。撤權後舊授權不得讀明細、總數、報告或通知連結。核對部署事件、完整快照、多版與回滾 |
| SR09／R02、03、07、08 | 同批 CycloneDX 1.6／1.7 經直連、代理、斷網完整及增量匯入。對照 AI 停用、OpenAI 相容、Corgi 與受控代理失聯 | 核對每個來源的更新時間及新增修訂數、命中集合與未知原因。失敗保留舊資料，公開端無公司內容，通報持續 |
| SR10／R06、09 | 授權的站內、瀏覽器、郵件與 Slack 收件端驗送達、暫時失敗、結果未知與未接手升級 | 逐管道追到實際收件，按既定排程重試，結果未知先對帳，接手後停止提醒。保存去識別時間線 |
| SR11／R09、10 | 暫停隔離 Worker、模擬來源延遲、監測缺樣、備份過期、低容量與憑證到期，同時中斷主要通知 | 外部值班收到預警、升級、恢復各一次，同狀態去重。核對首次派送時間與佇列年齡 |
| SR12／R05、11 | 以合成敏感標記串起請求、角色異動、發布拒絕與復原。驗受限查閱及保存期限 | 以代號及 requestId 能關聯，日誌無標記、權杖或完整請求，未授權者不得讀寫 |
| SR13／R10、11 | 另一人自異機不可覆寫副本還原空庫。試損壞副本、錯主金鑰與非空庫 | 拒絕不合條件操作，原庫保留。驗舊工作階段失效、通知對帳及重送差異。RPO ≤ 24 小時、RTO ≤ 4 小時 |
| SR14／R01、10 | 正式規模副本逐段升級至 V31，含 V15 鎖表、V19 空號與舊清冊重匯。演練相容回復及不相容還原 | 記錄 WAL、磁碟峰值、停寫與重算時間，未超核准維護窗。不得自動降版 |
| SR15／R03、10 | 依發布表使用閒置率至少 80% 的參考主機與獨立壓測端，50 人並行 30 分鐘 | 核對命中集合、錯誤、千份清冊載入耗時。列表與首頁 P95 ≤ 2、3 秒，比對 ≤ 5 分鐘，重大首次實際派送 ≤ 60 秒 |
| SR16／R01～11 | 連網及隔離環境同版重跑，負例缺一條、混用候選、核准失效及復原後重新放行 | 逐項可追溯至相同候選和適用環境。缺項不放行，保留人工決策、開流時間與撤回路徑 |

## 驗收紀錄格式

每次在[任務紀錄](../tracking/devlog/tasks.md)追加批次、任務、SR／R、版次與平台、候選摘要、環境類別、開始結束時間、預期／實際、結果、遮罩證據參照、阻塞原因、重跑條件及清理結果。未執行填未驗證，不能填零。RPO 自最後可復原資料點算至中斷，RTO 自中斷算至驗收可服務。不得提交受管設定、原始日誌及備份。必要保留資產依個人規範在最小目錄附 Keep.md，其餘立即清理。

### SR11～14 隔離演練

每分鐘在監測機執行 `python3 -B deploy/monitor.py config.json sample.json state.json`。參考 [設定](../../deploy/monitor.example.json)，每個環境和服務獨立持久目錄。primary 和 fallback 是受管絕對路徑，從標準輸入讀事件 JSON，以 id 去重，確認送達才退出 0。連續兩輪缺樣、狀態升級及恢復可用 [測試](../../deploy/tests/monitor.py) 演練。獨立平台另監看每分鐘成功訊號，兩次未到即接手。拒絕把 Docker socket、擁有者帳密或原始請求交給監測端。

- DBA 在既有受限收集器執行 `psql -XqAt -v ON_ERROR_STOP=1 -v version="$VERSION" -f deploy/sample.sql`。僅匯出彙總，加上 scope。收集角色依 [SQL](../../deploy/sample.sql) 僅讀取 worker_heartbeat、source、notice、alert、notification_alert、notification、delivery、delivery_attempt 的必要欄位，包含 notice 的 alert_id、urgency、created_at、handled_at。監測端無業務表讀權。依[獨立採樣指南](../../deploy/monitor.md)接入磁碟、已驗副本及保存鎖三份來源，TLS 由監測機直接驗證。門檻見[機制](../architecture/security-mechanisms.md)。
- V32 以近一天首次重大 notice.created_at 至首次 delivery_attempt.dispatched_at 的最大差值預警。SMTP 完整寫出郵件或 Slack 寫出請求才記時，回覆遺失仍列結果未知。待處理或尚未寫出持續計時，排除已判定僅站內的通知。可能送出但缺時間證據時回報未知，已知超過 60 秒優先升級。舊資料不以 started_at 回填。
- 主機留存鎖定操作紀錄，受限稽核端以 requestId、主體及目標代號、操作 ID 與 UTC 時間關聯。逐項測未授權查閱、竄改、保存及敏感標記。另依[復原手冊](backup-and-recovery.md)由不同人演練，不以本機副本代表異機保留鎖。

### 受管試行重跑

僅在一次性 Docker 測試機，依本機指南建立 `~/workspace/tests/pointer/<任務>/src`，另建同層 tmp、docker、sit。確認實體路徑、TMPDIR、Docker context、VERSION、OpenSSL 3+，使用預載的同版測試映像。依 [離線交付](../../deploy/README.md#離線交付--offline-transport) 匯出到 sit/bundle，保存 index.json 摘要。從 src 執行以下步驟，GOCACHE、GOPATH 指向任務目錄。

```bash
(cd deploy/trust && go vet ./... && go test -count=1 ./... && go build -o ../../../sit/release-trust .)
python3 -B deploy/tests/managed_sit.py "$INDEX_SHA" --database both
node deploy/tests/load/acceptance.test.mjs
```

測試以合成金鑰、回環 HTTPS、臨時專案及隨附與外部測試庫演練合併、分離模式。隨附庫停在 waiting，外部庫以合成收據演練確認。全程不切換流量，正式簽署與開流仍須獨立演練。

### 正式覆核

1. 建置人員凍結一次 Git、平台、VERSION、封裝與 index 摘要。報告要對應這批映像，任一檔案異動重建索引並重驗。保留掃描結果目錄原狀，交付為受管主機的 risk/。正式 evidence.json 使用 `{"format":1,"risk":"<passed.json 的 SHA256>","entries":[]}`，每站每項填一列，欄位見 [合成範本](../../deploy/tests/risk.py)。sit 僅使用 format、entries。簽署前先依[原件核對指南](../../deploy/evidence.md)以 --originals 比對雙站原件與索引。覆核人須按 ref 調閱受限原件並比對 sha256，檢查工具版本、授權範圍與實際結果。受管入口在套用與確認開流時會重算掃描、SBOM、裁決及 KEV 摘要，重查時效。
2. QA 以獨立壓測端與 8 vCPU、32 GiB、SSD 參考機執行，閒置率確認後才排 50 人 30 分鐘。依[分離壓測端](../../deploy/tests/load/README.md)設定 LOAD_SSH。未設定時僅供同機比較。分列 inventory_load_seconds、千份清冊比對、公告發布、入庫、命中、重評、首次派送及回覆。派送端另核對實際請求時間。試跑縮短、缺樣、混版或未達規模均不得核准 R10。
3. 發布人員依[發布表](../requirements/release.md)比對兩站同版 R01～11，另查信任清單版本與期限、回復版及主金鑰、維護窗和獨立復原紀錄。任何缺件即暫緩，人工決策與實際開流時間另記。

| 未驗證項目 | 補證主責 |
|---|---|
| 空白主機離線載入、四拓撲受管套用、中斷處置、停流與開流、雙站同版 R01、03、04 | 平台維運、QA |
| 來源、代理、企業 IdP、撤權、實際收件、AI、受控代理、隔離站 R02、05～09 | 整合、身分管理與各端點負責人 |
| 監測外部值班、鎖定保存、正式規模遷移、復原與負載 R09、10 | 值班主管、DBA、獨立復原人與效能 QA |
| 分支保護、重掃與風險裁決、金鑰及稽核、維護窗與最後決策 R11 | 儲存庫管理員、資安及發布負責人 |
