# Husky 整合驗收重跑索引

[HP01～12 規格](../requirements/husky-spec.md)定義預期行為。實測結果只查 [tasks.md](../tracking/devlog/tasks.md) 的批次、版本與 HP 編號。V28 基線及 HP01、HP02、HP09 的既有 CI 證據見 [M12](../tracking/devlog/tasks.md#husky-m12)。缺少該版本、環境或案例的紀錄時列為未驗證，勿沿用其他批次的結論。

## 重跑入口

在合流後的候選版執行。依[本機指南](local-development.md)建立全新的隔離副本，排除 `local/`、`.git`、依賴和舊輸出。先確認副本、HOME、TMPDIR、Go 與 npm 快取、瀏覽器資料和報告的實路徑都在本次 `~/workspace/tests/pointer/<任務>/`。Docker 主機只用該處專用絕對路徑 bind，檢查實際掛載。下列指令從副本根目錄執行。依案例選用，每個入口同版只需跑一次。

| 入口 | 指令與範圍 |
|---|---|
| CLI | `(cd integrations/husky && python3 -B -m unittest -v test_pointer)`。見 [test_pointer.py](../../integrations/husky/test_pointer.py)。假接收端與補產替身只能驗證 CLI 行為。 |
| Go | `(cd services/server && go test -count=1 -v ./internal/identity ./internal/inventory ./internal/deployment ./internal/alerts)`。先設定隔離 PostgreSQL 的 PG 連線變數及已遷移至候選版的 `TEST_TEMPLATE`。檢查 SKIP，資料庫略過須另列。 |
| Web | 依本機指南安裝副本依賴並設定 CHROME、SCREENS，執行 `npm test --prefix apps/web` 與 `node deploy/tests/ui-alignment.mjs`。另以真實帳號操作中英文桌面與窄螢幕。 |
| 整合 | 在原 HOME 的獨立 shell 以新任務名執行 `bash deploy/check.sh M15-replay-01`。腳本自建隔離目錄，含 Go、契約、HTTPS、瀏覽器與還原檢查，已涵蓋的 Go 案例免重跑。 |
| 實送 | 依[中文](ci-cd-and-agent-integration.md)或[英文操作指南](../en/guides/ci-cd-and-agent-integration.md)在測試 Pointer 依序執行 prepare、upload、必要時 poll，部署成功後另跑 event 或 snapshot。以服務頁、告警詳情、稽核與工作紀錄交叉查證。 |

## 案例與測試檔

下表 Go 路徑相對於 [services/server/internal](../../services/server/internal/)，整合腳本相對於 [deploy/tests](../../deploy/tests/)。檔案提供可重用的測資或斷言。右欄列需另外觀察的條件，不能由整套測試退出碼推定。每組獨立使用新的建置與部署 ID，只有同一筆重送沿用 ID。

| 案例 | 入口與測試檔 | 操作與判讀 |
|---|---|---|
| HP01 | Go `identity/ingest_tokens_test.go`、`inventory/ingest_test.go`，整合 `v2.mjs`，實送 | 單庫兩目錄各送一個服務，同名建置各有一份清冊。交叉上傳應拒絕，同服務另一權杖查工作回 404，一般 jobs 拒絕推送權杖。撤銷後重送查 401 與稽核，確認無跨服務讀寫。 |
| HP02 | CLI，Go `inventory/cyclonedx_test.go`，[四棧](#hp11) | 比較 1.6、1.7 輸入與輸出雜湊。缺檔才補產 1.6。分別提供錯版、錯來源、缺少已知依賴及離線缺件，查停止原因和舊修訂仍在。 |
| HP03 | Go `inventory/http_test.go`、`deployment/http_test.go`，實送 | 同 SHA 以兩個名稱送不同產物，核對兩筆建置。重放僅有 imageDigest 的舊請求，再以同 buildId 更換 JAR 摘要，查 409 和原資料。 |
| HP04 | CLI，Go `deployment/state_test.go`、`deployment/http_test.go`，整合 `deployment.mjs` | 先送 CD 再補清冊，查待確認與重評。模擬部署失敗，確認未送成功事件。重送同事件只留一筆，同 ID 改內容回 409。不同 ID、同觀測時間的矛盾快照不得觸發修復。 |
| HP05 | Go `deployment/http_test.go`，實送 | 兩服務的同名環境分別指定正式與非正式，再送快照確認分類保留。只更新 UAT，查 PROD 仍命中。用舊分類版本寫入查 409，降級查人工檢視與稽核。 |
| HP06 | Go `alerts/alerts_test.go`、`alerts/remediations_test.go`，實送 | 依下方時序送滾動更新。查待驗證、前後證據、分頁與原通報。另核對人工已標修復、接受風險與審查中的案件未被跳過審核。 |
| HP07 | Go `alerts/alerts_test.go`、`deployment/state_test.go`，實送 | 每次從命中基線重建，只改一項為元件消失、另一版本仍命中、公告未涵蓋、摘要不符、缺部署時間或比對未完成。記下仍命中或缺口與驗證阻擋原因，確認無自動修復。補齊後再評。 |
| HP08 | Go `alerts/alerts_test.go`、`alerts/remediations_test.go`，整合 `alerts.mjs`，實送 | 同一快照同時重評兩次，再送連續安全快照及遲到的舊快照，確認歷程唯一且現況不倒退。分別在驗證前後回滾，查失效原因、原案恢復或新案關聯與通報。 |
| HP09 | CLI，Go `inventory/ingest_test.go`，實送 | 以測試代理依序丟棄首次回應、回 429，再放行。對照同鍵同本文與唯一工作。另測持續斷線至重試上限、401／403／409 立即停止。暫停 worker 造成 202 後逾時，恢復後續查原工作。另以受控匯入錯誤查 failed。檢查日誌及附件無密鑰。 |
| HP10 | Go `identity/ingest_tokens_test.go`、`deployment/http_test.go`，Web [ingest.test.mjs](../../apps/web/tests/ingest.test.mjs)，實送 | 以無權帳號查服務、環境及歷程，確認無筆數、連結或操作外洩。管理者改分類、輪替 CI 與 CD 密鑰，查舊值失效、跨環境拒絕及稽核。切換語系和 320px 視窗，檢查範例只含別名、可複製及錯誤可讀。 |
| HP11 | [四棧 CLI、容器與實機](#hp11) | 逐棧區分固定清冊沿用、實際補產、推送及 Husky 執行。 |
| HP12 | 整合 `recovery.mjs`、[升級與回復演練](#hp12) | 分開核對一般還原、V28 升級相容性、停用自動回填及舊版回復。 |

### HP06～08 共用時序

採用 `alerts/alerts_test.go` 的 1.4 命中、1.5 明確排除公告及完整建置座標。在隔離 API 與 worker 啟用 `AUTO_REMEDIATION=true`，每步等待該次重評完成。以同一正式環境送不同 snapshotId、遞增 observedAt 的完整快照，成員帶正確摘要和實際 deployedAt。

1. 先送 10 台 1.4，留存告警及通報 ID。改成 2 台 1.4 加 8 台 1.5，仍須命中。
2. 再送 10 台 1.5，查 `standing=cleared`、`state=fixed` 和一筆修復。以 `GET /api/v1/alerts/{id}/remediations?limit=1` 及後續游標核對元件、清冊、SHA、生效與記錄時間。
3. 用更早 observedAt 重放舊狀態測亂序。另以新時間回報 1.4 測真實回滾。結案後回滾的分支從獨立基線重跑，在回滾前完成人工驗證。

<a id="hp11"></a>
### HP11 四棧與 Husky

依 [CLI README](../../integrations/husky/README.zh-TW.md) 核對 `examples.sh`、`Dockerfile`、工具版次及離線快取。在隔離的 `integrations/husky/` 先跑 `sh examples.sh prepare fixtures`。另建排除各棧 `bom.cdx.json` 的乾淨副本，備妥 Spring JAR、npm 鎖檔、Go 模組快取與固定版 cdxgen，跑 `sh examples.sh generate generated`。逐棧比較設定的 `expected`、實際 PURL 和版本。

| 來源 | 必查已知依賴 | 另核對 |
|---|---|---|
| spring | spring-boot 3.3.0、spring-core 6.1.8 | 對照 Maven 解析與 JAR 內間接依賴 |
| vue | vue 3.5.22、vite 7.1.12 | 對照鎖檔與開發依賴標記，不能只掃 dist |
| node | is-odd 3.0.1、is-number 6.0.0 | 對照工作區及實際發布套件 |
| go | github.com/google/uuid v1.6.0 | 對照 go.mod、go.sum、replace 與可得的 binary module 資訊 |

容器另用相同輸入及新輸出，工作目錄放在任務的 `docker/cli/input/`，只含受信任的 CLI、腳本、設定和四棧輸入。以下在各自副本內執行，`IMAGE` 指向已核准的工具映像摘要，`OUT` 為專用、可寫且初始為空的絕對路徑，`MODE` 選 prepare 或 generate。將 `MODULES` 指向專用的 Go 模組快取絕對路徑（沿用清冊時可用空目錄）。補產用 generator 映像。缺件時記錄受阻的棧與步驟。

```sh
docker run --rm --pull=never --read-only --network none --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$(pwd -P),dst=/work,readonly" \
  --mount "type=bind,src=$OUT,dst=/out" \
  --mount "type=bind,src=$MODULES,dst=/modules,readonly" -e GOMODCACHE=/modules \
  --workdir /work --entrypoint /bin/sh "$IMAGE" examples.sh "$MODE" /out/run
```

檢查各棧 `build.json` 的來源、版本、產物、清冊摘要與 `origin`，逐一依指南用對應設定和服務權杖上傳並追查工作。補產摘要逐棧走可信通道。列出無法證實的 OS、動態或私有依賴。Husky 實機另依 [H1～H7](../requirements/husky-plugin-contract.md) 以 `plugin.yaml` 核對觸發、附件、座標、傳檔、憑證、部署輸入及原件補送。只解析 manifest 或執行容器無法證明實機送達。

<a id="hp12"></a>
### HP12 升級與回復演練

1. 依 [V28 基線](../tracking/devlog/tasks.md#husky-m12) 在隔離舊版建立服務、清冊、部署、告警、人工處理與稽核。保存原請求、冪等鍵及去識別化的 ID、筆數和狀態供比對。依[升級手冊](ci-cd-and-agent-integration.md)停寫、備份並試還原。
2. 請 DBA 先核對[舊庫分帳](../../deploy/README.zh-TW.md#分開資料庫帳號)，再用候選版執行 `pointer_compose run --rm migrate`，核對 Flyway 已成功套用 V29～V32、應用帳號權限與就緒。確認舊派送紀錄的 `dispatched_at` 仍為 NULL。保持自動回填關閉。先核對歷史未新增修復，再重送原 multipart 及只帶 imageDigest 的舊部署。確認同一工作、部署無重複。以新 ID 送舊格式驗證仍可寫入、查詢。
3. 重跑 HP06 的安全快照，查現況可解除而案件未自動轉 fixed，操作人工修復與驗證，核對舊稽核和新增活動。另在啟用後產生一筆修復，再關閉，確認既有紀錄保留且回滾仍可追查。
4. 實際按[還原程序](../../deploy/README.zh-TW.md#從備份還原)切回舊版空庫副本，使用任務下新的資料目錄。核對登入、原請求重送、歷史對帳、通知待確認及備份後差異。記錄停機、還原耗時及未復原區間，保留原庫至對帳完成。

## 接收端效能

在基準版和候選版的隔離副本使用同一份測試碼，從副本根目錄執行。

```sh
(cd services/server && go test ./internal/inventory ./internal/deployment -run '^$' -bench Husky -benchmem -benchtime=300ms -count=3)
```

- `BenchmarkHuskyIngest` 量測 multipart 請求準備、清冊解析、欄位與摘要處理（100／10,000 個元件）。`BenchmarkHuskySnapshot` 量測完整快照判定（100／1,000 個建置）。兩者都不包含資料庫與網路。比較同主機耗時及每次配置位元組中位數。
- 另用 V32 或候選版對應的隔離 PostgreSQL，逐次送出新建置、查詢回傳的工作、回報事件和完整快照。分開統計四條路由，核對 HTTP 狀態依序為 202、200、200、200。每輪使用新識別碼及遞增觀測時間。相同請求的重播另計，避免把冪等回應混入寫入時間。
- 快照測到 1,000 個不同建置，本文須在 512 KiB 內。超過成員上限的請求應回 422。核對各版本與數量，衝突時不得當成已確認。實機另量測 TLS、網路及背景工作時間。

## 證據與清理

每次在 [tasks.md](../tracking/devlog/tasks.md) 依 HP 編號分列假接收端、真實 Pointer、CLI、容器及實機 Husky。記錄主機、提交與映像摘要、schema、指令、資料量、階段耗時、拒絕與重試次數、工作與部署 ID、缺口、修復及回滾數，註明通過、失敗或未跑及原因。只附去識別化證據位置，勿貼憑證或原始清冊。發布另依[發布驗收表](../requirements/release.md)。

解除本次容器與網路並確認卸載，清理專用副本及快取。保留證據時在最小範圍寫 Keep.md，安全可刪但未清理者寫 DELETED_SAFE.md。
