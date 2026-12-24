# Pointer｜PM Agent 開工交接

**M6「發布驗證」進行中，尚不可發布。** `main` 已合併 T15 全產品審查修正，資料庫升到 V22。候選版 `cf02702`（`pointer-20261225-d65lz3`）通過四種部署的功能驗收，**參考負載未通過**。詳見[任務紀錄](tasks.md)最後一節。

**接續點**

1. **重測負載。** 上次測試時主機被其他程式占滿，平均只有 14.5% 閒置，無法判斷是否為程式退化。先以 `iostat -w 60 -c 2` 確認閒置達 80%，再於 `~/workspace/worktrees/pointer/` 的 worktree 執行 `LOAD=1 bash deploy/check.sh T15`，約 70 分鐘，勿與其他驗收同時執行。列表 P95 須在 2 秒內、首頁 3 秒內、零失敗，首次派送在 1 分鐘內。
2. **判讀結果。** 對照前版 `47abbd7`，列表 P95 71 毫秒、首頁資料 251 毫秒。閒置主機仍未達標即視為退化。先查清冊比對，載入階段的 1,000 份比對由 353 秒增至 1,437 秒，原因尚未確認。
3. **補齊發布條件。** 官方映像弱點待修補或裁決，14 個公開來源的直連證據來自 `78a64e3`，候選版待重驗，其餘見下方 M6 表。
4. **排定遺留問題。** 未修正與未驗證項目列在 T15 紀錄。無法判定版本的元件是否列為疑似，須由使用者決定。

**升級注意**　V15 回填需要額外磁碟空間，V16～V22 在正式資料量的耗時尚未量測。分開資料庫帳號與升級步驟見[部署手冊](../deploy/README.md)。

**本機證據**　T15 在 `~/workspace/tests/pointer/T15/20261225.d65LZ3/evidence/`，受干擾的負載數據在其中的 `load-contended/`。前版功能與負載在 `~/workspace/tests/pointer/T14/20261224.Gw2a3W/evidence/`，V14／V15 對照與映像掃描在 `~/workspace/tests/pointer/T14/perf/evidence/`。

## 一行開工指令

在本機終端執行。若已在 Pointer 的 Agent 對話中，直接貼上單引號內的指令。

```bash
codex -C "$HOME/kywk/project/pointer" '你是 Pointer 的 PM Agent。請先讀 docs/handoff.md，核對 Git 與 docs/tasks.md，依核定計畫從首個未完成且前置已滿足的任務直接開工，負責分工、實作、驗收、更新進度與交接，逐批 commit。'
```

## 接手後先做三件事

1. **確認接續點。** 讀取 `~/.agents/rules/personal.md` 與適用的專案規則。在 Herdr 環境先載入 `herdr-workflow`。執行 `git status --short --branch`、`git log -5 --oneline`，對照[任務表](tasks.md)的任務卡及交付紀錄。若已有新進度，以實際程式與驗收證據修正接續點。
2. **排定本批分工。** 依[上線驗收表](requirements/release.md)、[第一版案例](requirements/mvp.md)、[安全與維運情境](requirements/security-operations.md)及[開發計畫](implementation-plan.md)的 M6 列出每項缺口。開工時將 T14 與 M6 標為「進行中」。
3. **先向使用者確認外部條件。** R06 需要測試信箱、SMTP 帳號與 Slack 頻道，R07 需要 OpenAI 相容端點與 Corgi 專案，另需正式 OIDC、企業代理及隔離環境。沒有取得的項目保留「未驗證」，其餘先做。

## M6 分工與驗收

| 工作 | 實作起點 | PM 驗收時要看到的結果 |
| --- | --- | --- |
| 實際整合 | 由使用者提供帳號與端點 | R02 企業代理、R05、R06、R07 的實機結果 |
| 公司環境 | [部署手冊](../deploy/README.md) | 隔離站點、32 GiB 主機與獨立壓測端，以及由另一人依手冊完成還原 |
| 官方映像弱點 | 手冊的「部署前掃描映像」 | 固定 PostgreSQL 17.12、Flyway 13.15.0，仍有 36 項高風險及 1 項重大，待修補或明確裁決 |
| 公開來源重驗 | 候選版直連 14 個來源 | [前版紀錄](tasks.md#r02-公開來源)。本版尚未直連重驗 |
| 候選版重驗 | `LOAD=1 bash deploy/check.sh T15`，約 70 分鐘 | 程式再有修改時，以同一映像重跑功能與負載。負載腳本在 `deploy/tests/load/` |

## 可直接沿用的程式

後端在 `services/server/internal/`，前端在 `apps/web/src/`。端點與規則見[介面說明](architecture/interfaces.md)與 [OpenAPI](../contracts/openapi.yaml)。

| 位置 | 用法與注意事項 |
| --- | --- |
| [情資寫入](../services/server/internal/intelligence/ingest.go) | 連網來源與離線匯入共用正規化、修訂與排入比對的流程。來源的 `position` 與文件在同一交易更新 |
| [情資閱讀](../services/server/internal/intelligence/reading.go) | `VulnerabilityItem`、`ArticleItem` 供各清單共用。`noted_at` 決定排序，匯入舊資料時不應讓舊漏洞變成最新 |
| [對外連線](../services/server/internal/platform/outbound.go) | 來源與 AI 共用。離線模式不應建立任何對外連線 |
| [AI 助理](../services/server/internal/ai/) | 只能讀公開情資與自己的資料表，由測試檢查。`fixed_versions` 從公告推導修補版本 |
| [服務影響與比較](../services/server/internal/exposure/) | 判定、部署與告警的組合查詢。`software` 對應跨清冊的同一套件，清冊清除後，沒有引用的項目可留作對應 |
| [通報](../services/server/internal/notification/announce.go) | 經 `publish` 寫入。`occasion` 需能代表同一事件，重複呼叫不會重送。新種類需擴充 `notification.kind` 的檢查條件 |
| [派送](../services/server/internal/notification/send.go) | 派送前以資料庫函式 `delivery_obstacle` 重查是否仍需送出。還原後待確認者為 `held`，只能由 `recovery/deliveries` 決定 |
| [告警](../services/server/internal/alerts/store.go) | 同一交易核對後寫入 `alert`、`alert_activity` 與 `notice`。前端共用 `alert.ts`、`AlertLines.vue` |
| [部署](../services/server/internal/deployment/) | `deployed_version` 是目前有效版本，`deployment_report` 保留原始證據 |
| [離線情資包](../services/server/internal/bundle/) | 格式、簽章與驗證。`mirror` 在連網主機收集資料，`intelligence/offline.go` 在內網匯入 |
| [保存與復原](../services/server/internal/recovery/) | `Guard` 在背景工作啟動前辨識還原的資料庫。新的背景派送須放在它之後。清理規則在 `retention/clean.go`，新增資料表時需檢查是否引用清冊、告警或通知 |
| [工作佇列](../services/server/internal/platform/queue.go) | 以 `platform.Enqueue` 在同一交易排入，在 `platform.Lane` 登記處理函式。寫入一律經 `job.Write`。新工作種類需擴充 `job.kind` 的檢查條件 |
| [路由與授權](../services/server/internal/identity/http.go) | 用 `Server.Route`、`visible_services`、`Call.Once`（冪等）。可選的篩選條件用 `Call.Filter`。分頁依排序選用 `Page`、`Newest`、`Latest`（時間）或 `Ordered`（自訂順序） |
| [遷移](../db/migrations/) | 目前到 V22，下一份為 V23。V19 未使用，不可補用。同步更新 `platform/http.go` 的 `schema` |
| 測試 | Go 測試用 `testdb`、`testapi`。單獨執行時需設定 `TEST_TEMPLATE`，否則資料庫測試會略過而顯示通過。部署驗收在 [deploy/tests](../deploy/tests/) 新增情境檔，再於 `verify.py` 登記。郵件與 Slack 使用 `receiver.mjs`，AI 使用 `model.mjs`。各情境使用自己的套件名稱與 CVE 編號，避免互相命中 |

## 每批交付與收尾

- **執行前**確認 `go version` 為 1.27、Node、Chrome、Docker 主機及路徑。將 `/opt/homebrew/bin` 放在 PATH 最前，先 `unset GOBIN`。安裝工具前將 GOPATH 指到測試目錄。原始碼可在 `~/workspace/worktrees/pointer/<分支>` 開發。測試、快取、暫存與 Docker 掛載都放在 `~/workspace/tests/pointer/<任務>/<本次識別>/`。維持 Dropbox 與 Maestral 原狀。
- **驗收時**執行 `bash deploy/check.sh <任務>`，約七分鐘，從部署後的頁面、API 與工作結果核對預期和實際值。更新[任務表](tasks.md)、[上線驗收表](requirements/release.md)及本頁。模擬結果不可填為實機通過。
- **提交前**保留去識別化證據，清理專用容器、網路及可重建資料，依個人規則留下 `KEEP.md` 或 `DELETED_SAFE.md`。每次 commit 前載入 `smart-commit`，完成候選及 staged 機密掃描，只提交本批變更。
- **Docker 網段**　若建立網路時出現位址不足，原因是主機上累積的其他專案網路。驗收程式使用自己的 198.18.0.0/16 小網段，請勿清理他人的網路。

## 待追蹤事項

- **來源**　BleepingComputer 對程式連線回應 403，使用者決定維持停用。其他 14 個來源已實際連線。企業代理待候選版驗證。
- **實際通報**　郵件與 Slack 只在合成收件端驗證。R06 需使用者提供獲授權的測試信箱、SMTP 帳號與 Slack 頻道，才能實機驗證。
- **AI 供應端**　三種模式只以模擬端點驗證。R07 需使用者提供獲授權的 OpenAI 相容端點與 Corgi 專案，才能實機驗證。密鑰由系統管理者直接在「整合憑證」登錄，勿貼入對話或文件。
- **瀏覽器彈窗**　只在 Pointer 頁面開啟時顯示。關閉頁面後仍要收到需另行實作 Web Push，會經過瀏覽器廠商的服務。
- **離線與復原**　隔離環境的人工移轉、外部備份儲存、密鑰管理工具及 Docker 日誌保留 90 天，都需在公司環境設定與驗證。
- **正式環境**　企業 OIDC 尚待實測。全部 R01～R11 通過後才能標記正式可部署。
