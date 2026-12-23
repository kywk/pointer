# Pointer｜PM Agent 開工交接

**下一批是 M3「通報與修復」，從 T06 部署證據開始。** M2 已能從一筆判定追到公告修訂、清冊版本、元件與理由。M3 要接上「哪個版本在哪裡運行」，再據此開立告警、送出通知並驗證結案。

## 一行開工指令

在本機終端執行。若已在 Pointer 的 Agent 對話中，直接貼上單引號內的指令。

```bash
codex -C "$HOME/kywk/project/pointer" '你是 Pointer 的 PM Agent。請先讀 docs/handoff.md，核對 Git 與 docs/tasks.md，依核定計畫從首個未完成且前置已滿足的任務直接開工，負責分工、實作、驗收、更新進度與交接，逐批 commit。'
```

## 接手後先做三件事

1. **確認接續點。** 讀取 `~/.agents/rules/personal.md` 與適用的專案規則。在 Herdr 環境先載入 `herdr-workflow`。執行 `git status --short --branch`、`git log -5 --oneline`，對照[任務表](tasks.md)的任務卡及交付紀錄。若已有新進度，以實際程式與驗收證據修正接續點。
2. **排定本批分工。** 依[正式規格](requirements/spec.md)、[開發計畫](implementation-plan.md)的 M3 和 Q47～Q50、Q52 確認範圍。三項任務前後相依，依 T06 → T07 → T08 執行。開工時將任務與 M3 標為「進行中」。
3. **先寫一個可重播案例。** 沿用付款組、物流組及[兩份合成清冊](../deploy/samples/README.md)。

> 付款服務 1.4 命中 9.0 的漏洞，1.5 已排除。正式環境有十個執行個體，快照顯示八個 1.5、兩個 1.4，告警維持進行中。兩個 1.4 退出且快照完整後才能驗證結案。之後回滾到 1.4，系統建立關聯新案並重新通知。遲到的舊快照不改變目前狀態。物流組全程看不到付款服務的部署、告警與總數。

## M3 分工與驗收

| 任務 | 實作起點 | PM 驗收時要看到的結果 |
| --- | --- | --- |
| T06 部署證據 | 新增 `deployment` 模組與頁面。CD 事件、完整快照及手動登錄三種輸入，依建置識別碼與映像摘要關聯清冊 | 並行版本、移除、回滾、遲到快照與同時間互斥證據均正確。找不到清冊時顯示資料缺口。手動登錄限主要團隊負責人或資安管理者，附證據與操作者（R04、Q49、Q50） |
| T07 告警與核准 | 新增 `alerts` 模組與處理頁。每個服務、環境與漏洞只有一筆進行中告警 | 接手、備註、修復、風險接受、驗證結案及回滾新案可追溯。申請人不能自批。升為 9.0、新列 KEV 或到期時重新通報。告警與待送通知同筆交易保存（R04、R05） |
| T08 通知與升級 | 新增 `notification` 模組與通知中心。站內、瀏覽器、郵件、Slack 四管道 | 團隊彙整、摘要、依五個間隔重試、人工補送、4／24／48 小時升級。站外不含內部資訊。只使用已授權的測試收件端（S09～S12、R06、R09） |

## 可直接沿用的程式

後端在 `services/server/internal/`，前端在 `apps/web/src/`。端點與規則見[介面說明](architecture/interfaces.md)與 [OpenAPI](../contracts/openapi.yaml)。

| 位置 | 用法與注意事項 |
| --- | --- |
| [判定](../services/server/internal/matching/match.go) | T07 由 `assessment` 開案。目前有效的判定需同時符合 `superseded_at IS NULL` 及 `build.revision_id = assessment.revision_id`。採用的公告修訂改變時，結論相同也會新增一筆，請比較 `verdict`、`urgency` 與 `disputed`，勿以新紀錄直接視為新事件 |
| 免發預警 | `build.historical` 與 `build.retired_at` 都具備才免發。T06 確認該建置仍在運行時需撤回停止運行證據，並讓 T07 重新評估 |
| [工作佇列](../services/server/internal/platform/queue.go) | 以 `platform.Enqueue` 在同一交易排入，在 `platform.Lane` 登記處理函式。寫入一律經 `job.Write`，失去租約的工作無法提交。新工作種類需擴充 `job.kind` 的檢查條件 |
| [路由與授權](../services/server/internal/identity/http.go) | 用 `Server.Route`、`visible_services`、`Call.Once`（冪等）及 `Call.Newest`（分頁）。CD 憑證範圍已有 `authorizeCD`，T06 要在寫入部署的同一交易內核對 |
| [遷移](../db/migrations/) | 目前到 V5，下一份為 V6。同步更新 `platform/http.go` 的 `schema`。驗收程式會自行計算遷移數量 |
| 測試 | Go 測試用 `testdb`、`testapi` 取得獨立資料庫與已登入的使用者。部署驗收在 [deploy/tests](../deploy/tests/) 新增情境檔，再於 `verify.py` 登記。API 回應會自動核對 OpenAPI |

## 每批交付與收尾

- **執行前**確認 Go 1.27、Node、Chrome、Docker 主機及路徑。原始碼可在 `~/workspace/worktrees/pointer/<分支>` 開發。測試、快取、暫存與 Docker 掛載都放在 `~/workspace/tests/pointer/<任務>/<本次識別>/`。維持 Dropbox 與 Maestral 原狀。
- **驗收時**執行 `bash deploy/check.sh <任務>`，約三分鐘，從部署後的頁面、API 與工作結果核對預期和實際值。更新[任務表](tasks.md)、[上線驗收表](requirements/release.md)及本頁。模擬結果不可填為實機通過。
- **提交前**保留去識別化證據，清理專用容器、網路及可重建資料，依個人規則留下 `KEEP.md` 或 `DELETED_SAFE.md`。每次 commit 前載入 `smart-commit`，完成候選及 staged 機密掃描，只提交本批變更。
- **Docker 網段**　若建立網路時出現位址不足，原因是主機上累積的其他專案網路。驗收程式使用自己的 198.18.0.0/16 小網段，請勿清理他人的網路。

## 待追蹤事項

- **來源**　BleepingComputer 對程式連線回應 403，需使用者決定洽詢來源、改用其他來源或停用。其他 14 個來源已實際連線。企業代理待候選版驗證。
- **覆核工作量**　真實公告間的版本範圍常有差異，會列為疑似命中。T07 的清單需讓資安團隊能依漏洞批次處理。
- **稽核清單**　`GET /admin/audit` 由舊到新排列，資料增加後不易查看近期事件。T10 或 T13 可改為由新到舊。
- **正式環境**　企業 OIDC 與候選版 R01～R05 尚待實測。全部 R01～R11 通過後才能標記正式可部署。
