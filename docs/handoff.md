# Pointer｜PM Agent 開工交接

**下一批是 M5「離線與復原」，從 T12 離線情資包開始。** M4 已提供可日常使用的情報站、服務影響檢視及繁體中文助理。M5 要讓斷網環境也能更新情資，並證明資料能從備份還原。

## 一行開工指令

在本機終端執行。若已在 Pointer 的 Agent 對話中，直接貼上單引號內的指令。

```bash
codex -C "$HOME/kywk/project/pointer" '你是 Pointer 的 PM Agent。請先讀 docs/handoff.md，核對 Git 與 docs/tasks.md，依核定計畫從首個未完成且前置已滿足的任務直接開工，負責分工、實作、驗收、更新進度與交接，逐批 commit。'
```

## 接手後先做三件事

1. **確認接續點。** 讀取 `~/.agents/rules/personal.md` 與適用的專案規則。在 Herdr 環境先載入 `herdr-workflow`。執行 `git status --short --branch`、`git log -5 --oneline`，對照[任務表](tasks.md)的任務卡及交付紀錄。若已有新進度，以實際程式與驗收證據修正接續點。
2. **排定本批分工。** 依[正式規格](requirements/spec.md)、[開發計畫](implementation-plan.md)的 M5、[離線情資包決策](adr/0008-offline-intelligence-import.md)與[安全與維運情境](requirements/security-operations.md)確認範圍。先做 T12，完成後才能做 T13。開工時將任務與 M5 標為「進行中」。
3. **先寫一個可重播案例。** 沿用付款組、物流組及[兩份合成清冊](../deploy/samples/README.md)。

> 連網主機以 `pointer-cli` 產生簽章的完整包與增量包。斷網環境依序匯入後，付款服務得到與直連相同的判定與告警，頁面同時顯示今天的匯入時間與資料涵蓋日期。重送同一包不產生新通報。未受信任的簽署者、缺少基準版本及版本倒退的包都遭拒收，原有資料與涵蓋日期不變。

## M5 分工與驗收

| 任務 | 實作起點 | PM 驗收時要看到的結果 |
| --- | --- | --- |
| T12 離線情資包 | 新增 `pointer-cli` 與匯入流程，沿用 `intelligence` 的正規化與寫入 | 完整與增量包、簽署與驗證、失敗保留原資料。直連、代理與離線三種模式的判定一致（S08、S15、R08） |
| T13 保存與災難復原 | 保存規則、每日備份、主金鑰復原與操作手冊 | 有效部署、未結案告警與稽核保留的清冊不被清理。還原後核對待送通知，記錄實際 RPO 與 RTO（S13、S14、S16、R10） |

ADR 0008 只決定打包與驗證流程，沒有指定簽署格式及私鑰保管方式。T12 選定後需記錄理由，私鑰不得進入資料包、日誌或版本庫。

## 可直接沿用的程式

後端在 `services/server/internal/`，前端在 `apps/web/src/`。端點與規則見[介面說明](architecture/interfaces.md)與 [OpenAPI](../contracts/openapi.yaml)。

| 位置 | 用法與注意事項 |
| --- | --- |
| [情資寫入](../services/server/internal/intelligence/ingest.go) | T12 匯入時沿用同一套正規化、修訂與排入比對的流程。來源的 `position` 與文件在同一交易更新 |
| [情資閱讀](../services/server/internal/intelligence/reading.go) | `VulnerabilityItem`、`ArticleItem` 供各清單共用。`noted_at` 決定排序，匯入舊資料時不應讓舊漏洞變成最新 |
| [對外連線](../services/server/internal/platform/outbound.go) | 來源與 AI 共用。離線模式不應建立任何對外連線 |
| [AI 助理](../services/server/internal/ai/) | 只能讀公開情資與自己的資料表，由測試檢查。`fixed_versions` 從公告推導修補版本 |
| [服務影響與比較](../services/server/internal/exposure/) | 判定、部署與告警的組合查詢。`software` 對應跨清冊的同一套件，T13 清理清冊時需一併處理 |
| [通報](../services/server/internal/notification/announce.go) | 經 `publish` 寫入。`occasion` 需能代表同一事件，重複呼叫不會重送。新種類需擴充 `notification.kind` 的檢查條件 |
| [派送](../services/server/internal/notification/send.go) | T13 還原後可用 `delivery.state` 與 `receipt` 核對。先停止 `Consume` 再處理備份中的 `pending` 與 `sending` |
| [告警](../services/server/internal/alerts/store.go) | 同一交易核對後寫入 `alert`、`alert_activity` 與 `notice`。前端共用 `alert.ts`、`AlertLines.vue` |
| [部署](../services/server/internal/deployment/) | `deployed_version` 是目前有效版本，`deployment_report` 保留原始證據 |
| [工作佇列](../services/server/internal/platform/queue.go) | 以 `platform.Enqueue` 在同一交易排入，在 `platform.Lane` 登記處理函式。寫入一律經 `job.Write`。新工作種類需擴充 `job.kind` 的檢查條件 |
| [路由與授權](../services/server/internal/identity/http.go) | 用 `Server.Route`、`visible_services`、`Call.Once`（冪等）。分頁依排序選用 `Page`、`Newest`、`Latest`（時間）或 `Ordered`（自訂順序） |
| [遷移](../db/migrations/) | 目前到 V11，下一份為 V12。同步更新 `platform/http.go` 的 `schema` |
| 測試 | Go 測試用 `testdb`、`testapi`。單獨執行時需設定 `TEST_TEMPLATE`，否則資料庫測試會略過而顯示通過。部署驗收在 [deploy/tests](../deploy/tests/) 新增情境檔，再於 `verify.py` 登記。郵件與 Slack 使用 `receiver.mjs`，AI 使用 `model.mjs`。各情境使用自己的套件名稱與 CVE 編號，避免互相命中 |

## 每批交付與收尾

- **執行前**確認 `go version` 為 1.27、Node、Chrome、Docker 主機及路徑。主機 PATH 上的 Go 可能較舊，會讓 `check.sh` 失敗。原始碼可在 `~/workspace/worktrees/pointer/<分支>` 開發。測試、快取、暫存與 Docker 掛載都放在 `~/workspace/tests/pointer/<任務>/<本次識別>/`。維持 Dropbox 與 Maestral 原狀。
- **驗收時**執行 `bash deploy/check.sh <任務>`，約七分鐘，從部署後的頁面、API 與工作結果核對預期和實際值。更新[任務表](tasks.md)、[上線驗收表](requirements/release.md)及本頁。模擬結果不可填為實機通過。
- **提交前**保留去識別化證據，清理專用容器、網路及可重建資料，依個人規則留下 `KEEP.md` 或 `DELETED_SAFE.md`。每次 commit 前載入 `smart-commit`，完成候選及 staged 機密掃描，只提交本批變更。
- **Docker 網段**　若建立網路時出現位址不足，原因是主機上累積的其他專案網路。驗收程式使用自己的 198.18.0.0/16 小網段，請勿清理他人的網路。

## 待追蹤事項

- **來源**　BleepingComputer 對程式連線回應 403，使用者決定維持停用。其他 14 個來源已實際連線。企業代理待候選版驗證。
- **實際通報**　郵件與 Slack 只在合成收件端驗證。R06 需使用者提供獲授權的測試信箱、SMTP 帳號與 Slack 頻道，才能實機驗證。
- **AI 供應端**　三種模式只以模擬端點驗證。R07 需使用者提供獲授權的 OpenAI 相容端點與 Corgi 專案，才能實機驗證。密鑰由系統管理者直接在「整合憑證」登錄，勿貼入對話或文件。
- **瀏覽器彈窗**　只在 Pointer 頁面開啟時顯示。關閉頁面後仍要收到需另行實作 Web Push，會經過瀏覽器廠商的服務。
- **稽核清單**　`GET /admin/audit` 由舊到新排列，資料增加後不易查看近期事件。T13 處理稽核保留時一併改為由新到舊。
- **正式環境**　企業 OIDC 與候選版 R01～R05 尚待實測。全部 R01～R11 通過後才能標記正式可部署。
