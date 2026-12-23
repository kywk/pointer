# Pointer｜PM Agent 開工交接

**下一批是 M4「情報閱讀與風險檢視」，從 T09 情報站開始。** M3 已能從部署證據開立告警、送出通知並驗證結案。M4 要讓使用者每天有理由打開網站，依角色看到最需要處理的事。

## 一行開工指令

在本機終端執行。若已在 Pointer 的 Agent 對話中，直接貼上單引號內的指令。

```bash
codex -C "$HOME/kywk/project/pointer" '你是 Pointer 的 PM Agent。請先讀 docs/handoff.md，核對 Git 與 docs/tasks.md，依核定計畫從首個未完成且前置已滿足的任務直接開工，負責分工、實作、驗收、更新進度與交接，逐批 commit。'
```

## 接手後先做三件事

1. **確認接續點。** 讀取 `~/.agents/rules/personal.md` 與適用的專案規則。在 Herdr 環境先載入 `herdr-workflow`。執行 `git status --short --branch`、`git log -5 --oneline`，對照[任務表](tasks.md)的任務卡及交付紀錄。若已有新進度，以實際程式與驗收證據修正接續點。
2. **排定本批分工。** 依[正式規格](requirements/spec.md)、[開發計畫](implementation-plan.md)的 M4 與[使用流程](requirements/experience.md)確認範圍。先做 T09，完成後 T10、T11 可並行。T12 前置也已滿足，有餘力時可提前。開工時將任務與 M4 標為「進行中」。
3. **先寫一個可重播案例。** 沿用付款組、物流組及[兩份合成清冊](../deploy/samples/README.md)。

> 付款組成員打開首頁，先看到所屬服務的未結案告警與未讀通知。物流組成員看到相同的公開情報，看不到付款組的告警與數量。沒有任何清冊的新帳號仍可閱讀新聞、查詢漏洞並訂閱關注項目，首頁標示「公司風險尚未評估」。KEV 來源逾期時，首頁顯示延遲警示。

## M4 分工與驗收

| 任務 | 實作起點 | PM 驗收時要看到的結果 |
| --- | --- | --- |
| T09 情報站與關注清單 | 新增首頁與 `watchlist`。目前 `/` 是服務範圍頁，需移到 `/services` 並更新導覽 | 角色首頁、新聞、漏洞、KEV、個人與團隊訂閱、來源狀態。無清冊仍可使用。新聞與 CVE 多對多關聯（Q25～Q28、Q35） |
| T10 服務影響與歷程 | 由 T05 判定、T06 部署及 T07 告警組成服務頁與元件頁 | 從 CVE 追到有權查看的服務、相依路徑、部署與修復進度。可比較不相鄰的兩份清冊（R03～R05、Q29、Q30） |
| T11 繁體中文情報助理 | 新增 `ai` 模組，只輸入公開文件 | 停用、OpenAI 相容 API、Corgi 三模式。附引用並標示未知。AI 失效時仍能發報（S04、R07、Q34） |

T11 的實機驗證需要使用者提供可用的 OpenAI 相容端點與 Corgi 環境。取得前先以隔離的模擬端點開發，R07 維持未驗證。

## 可直接沿用的程式

後端在 `services/server/internal/`，前端在 `apps/web/src/`。端點與規則見[介面說明](architecture/interfaces.md)與 [OpenAPI](../contracts/openapi.yaml)。

| 位置 | 用法與注意事項 |
| --- | --- |
| [摘要與重大情資](../services/server/internal/notification/announce.go) | `headlines` 依「該期間首次成為重大」選出漏洞，首頁的重大情資可沿用同一規則。`http.go` 的 `overview` 依讀者權限計算告警數與趨勢 |
| [通報](../services/server/internal/notification/announce.go) | 訂閱命中若要通知，經 `publish` 寫入。`occasion` 需能代表同一事件，重複呼叫不會重送。新種類需擴充 `notification.kind` 的檢查條件 |
| [派送](../services/server/internal/notification/send.go) | T13 還原後可用 `delivery.state` 與 `receipt` 核對。先停止 `Consume` 再處理備份中的 `pending` 與 `sending` |
| [告警](../services/server/internal/alerts/store.go) | 同一交易核對後寫入 `alert`、`alert_activity` 與 `notice`。前端共用 `alert.ts`、`AlertLines.vue` |
| [部署](../services/server/internal/deployment/) | `deployed_version` 是目前有效版本，`deployment_report` 保留原始證據 |
| [工作佇列](../services/server/internal/platform/queue.go) | 以 `platform.Enqueue` 在同一交易排入，在 `platform.Lane` 登記處理函式。寫入一律經 `job.Write`。新工作種類需擴充 `job.kind` 的檢查條件 |
| [路由與授權](../services/server/internal/identity/http.go) | 用 `Server.Route`、`visible_services`、`Call.Once`（冪等）及 `Call.Newest`（分頁） |
| [遷移](../db/migrations/) | 目前到 V8，下一份為 V9。同步更新 `platform/http.go` 的 `schema` |
| 測試 | Go 測試用 `testdb`、`testapi`。單獨執行時需設定 `TEST_TEMPLATE`，否則資料庫測試會略過而顯示通過。部署驗收在 [deploy/tests](../deploy/tests/) 新增情境檔，再於 `verify.py` 登記。郵件與 Slack 使用 `receiver.mjs` 合成收件端 |

## 每批交付與收尾

- **執行前**確認 `go version` 為 1.27、Node、Chrome、Docker 主機及路徑。主機 PATH 上的 Go 可能較舊，會讓 `check.sh` 失敗。原始碼可在 `~/workspace/worktrees/pointer/<分支>` 開發。測試、快取、暫存與 Docker 掛載都放在 `~/workspace/tests/pointer/<任務>/<本次識別>/`。維持 Dropbox 與 Maestral 原狀。
- **驗收時**執行 `bash deploy/check.sh <任務>`，約五分鐘，從部署後的頁面、API 與工作結果核對預期和實際值。更新[任務表](tasks.md)、[上線驗收表](requirements/release.md)及本頁。模擬結果不可填為實機通過。
- **提交前**保留去識別化證據，清理專用容器、網路及可重建資料，依個人規則留下 `KEEP.md` 或 `DELETED_SAFE.md`。每次 commit 前載入 `smart-commit`，完成候選及 staged 機密掃描，只提交本批變更。
- **Docker 網段**　若建立網路時出現位址不足，原因是主機上累積的其他專案網路。驗收程式使用自己的 198.18.0.0/16 小網段，請勿清理他人的網路。

## 待追蹤事項

- **來源**　BleepingComputer 對程式連線回應 403，使用者決定維持停用。其他 14 個來源已實際連線。企業代理待候選版驗證。
- **實際通報**　郵件與 Slack 只在合成收件端驗證。R06 需使用者提供獲授權的測試信箱、SMTP 帳號與 Slack 頻道，才能實機驗證。
- **瀏覽器彈窗**　只在 Pointer 頁面開啟時顯示。關閉頁面後仍要收到需另行實作 Web Push，會經過瀏覽器廠商的服務。
- **稽核清單**　`GET /admin/audit` 由舊到新排列，資料增加後不易查看近期事件。T10 或 T13 可改為由新到舊。
- **正式環境**　企業 OIDC 與候選版 R01～R05 尚待實測。全部 R01～R11 通過後才能標記正式可部署。
