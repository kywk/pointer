# Pointer｜PM Agent 開工交接

**下一批是 M2「走通一次比對」。** T03 情資取得和 T04 軟體清冊都可開工。兩邊都有可重播的輸入後，接 T05 內網版本比對。交付時要能從一筆判定追到公告修訂、清冊版本、元件與判定理由。

## 一行開工指令

在本機終端執行。若已在 Pointer 的 Agent 對話中，直接貼上單引號內的指令。

```bash
codex -C "$HOME/kywk/project/pointer" '你是 Pointer 的 PM Agent。請先讀 docs/handoff.md，核對 Git 與 docs/tasks.md，依核定計畫從首個未完成且前置已滿足的任務直接開工，負責分工、實作、驗收、更新進度與交接，逐批 commit。'
```

## 接手後先做三件事

1. **確認接續點。** 讀取 `~/.agents/rules/personal.md` 與適用的專案規則。在 Herdr 環境先載入 `herdr-workflow`。執行 `git status --short --branch`、`git log -5 --oneline`，對照[任務表](tasks.md)的任務卡及交付紀錄。保留現有變更。若已有新進度，以實際程式與驗收證據修正接續點，避免重做。
2. **排定本批分工。** 依[正式規格](requirements/spec.md)的實作與測試決策、[開發計畫](implementation-plan.md)的 M2 和 Q47、Q48，確認交付範圍。PM 統籌共用契約、遷移序號、整合測試與最終驗收。單人依 T03 → T04 → T05 執行，多人可並行 T03、T04。開始實作時將實際開工的任務與 M2 標為「進行中」。
3. **先寫一個可重播案例。** 依[詞彙表](../GLOSSARY.md)區分建置、元件版本及清冊，約定兩個模組交給 T05 的識別碼與證據欄位。建議沿用付款組與物流組，先寫以下合成測資和預期結果，接著實作來源同步與清冊匯入。

> 付款服務的兩份清冊分別含同一套件的 1.4 與 1.5。合成公告明列 1.4 受影響、1.5 已排除。付款組可查到兩筆判定及相依路徑。物流組可讀公告，但無權查看付款服務的清冊、工作或命中總數。將評分從 8.9 修訂為 9.0，只有確認命中的版本改變通報資格。再次匯入相同修訂，結果維持一致。

## M2 分工與驗收

| 任務 | 實作起點 | PM 驗收時要看到的結果 |
| --- | --- | --- |
| T03 情資取得與證據 | 在 `intelligence` 實作排程、直連及代理、來源信任、公告與評分修訂、KEV、健康狀態及全文搜尋。先重播合成公告，再逐一連線真實來源 | 新來源預設 C 級，升級須資安管理者核准。拒絕未核准的重新導向，文章腳本不執行。轉載可追到同一原始證據，更新逾期有警示。逐來源記錄成功時間、涵蓋範圍、新增與修訂筆數（S04、S06、S07、R02） |
| T04 軟體清冊 | 在 `inventory` 及 Vue 建立 CycloneDX JSON 1.6、1.7 匯入與歷次清冊查詢。保留原文、建置、元件及相依路徑 | 兩種版本均可匯入，五類元件涵蓋程度與缺口可見。錯誤格式、超限或結構不合法時，上一份有效清冊仍可用。未授權團隊無法讀取、匯入或查詢工作（S05、R03、Q47） |
| T05 內網版本比對 | 在 `matching` 分別重播「先公告後清冊」與「先清冊後公告修訂」，核對相同有效輸入的結果與證據 | 能解釋確認命中、疑似命中、確認不受影響、無法判定。涵蓋間接相依、同名異生態、缺版本、可信來源衝突及分數邊界。重播不重複計證，舊工作不能覆寫新判定（R03、Q47、Q48） |

- **判定順序**依[核心機制第 2、3 節](architecture/mechanisms.md)及[功能案例](requirements/mvp.md)。先確認元件與版本適用性，再採可信且適用的最高有效分數。適用性衝突時，新案列疑似命中送覆核，既有告警保留並標示爭議。
- **通報資格**只對確認命中計算。驗證 6.9 留站、7.0 與 8.9 每日摘要、9.0 或無分數的 KEV 立即通報。只有明確補登且已確認停用的歷史版本才免發預警。實際派送在 M3 驗收。
- **資料邊界**依[安全與維運情境](requirements/security-operations.md)。公開資料可共讀，清冊、服務及公司版本對應留在內網，不能送往外部查詢或 AI。真實來源受阻時記錄受阻項目，繼續合成測試及可獨立完成的工作。模擬結果不可填為 R02 實測通過。

## 開工前核對共用程式

以下以 M1 交付版 `3559ced` 為準。後端模組位於 `services/server/internal/`，前端位於 `apps/web/src/`。核對[規劃介面](architecture/interfaces.md)與[已實作 OpenAPI](../contracts/openapi.yaml)的差異，新增端點時同步更新契約、Go、Vue 及行為測試。

| 位置 | 下一步 |
| --- | --- |
| [Worker](../services/server/internal/platform/worker.go) 與 [PostgreSQL 工作佇列決策](adr/0006-postgresql-job-queue.md) | 現有 Worker 執行心跳與過期資料清理，`GET /api/v1/public/references` 只回傳公開連結。T03、T04 先約定共用工作領取、重試與授權查詢。長工作回 202、`jobId` 與查詢位置，重試型寫入遵循 `Idempotency-Key` 契約 |
| [身分路由](../services/server/internal/identity/http.go)、[服務權限](../db/migrations/V2__identity.sql) | 查詢先套用 `visible_services`，匯入另核對服務管理權。既有身分路由限制 32 KiB，SBOM 使用有獨立大小上限的 multipart 路徑，同步核對 [Nginx](../apps/web/nginx.conf) 與 API 的限制 |
| [Flyway 遷移](../db/migrations/)、[就緒探針](../services/server/internal/platform/http.go)、[驗收程式](../deploy/tests/verify.py) | 目前到 V2，下一份從 V3 開始。先協調序號，保留已套用的遷移。新增遷移時同步更新探針與驗收程式內的版本及數量斷言 |
| [驗收入口](../deploy/check.sh) 與[部署手冊](../deploy/README.md) | `bash deploy/check.sh` 可重跑 M1 四組部署。腳本目前將目錄、清理檢查及保留標記固定為 T02，擴充到 M2 時一併按任務調整，保留原本的路徑安全檢查 |

## 每批交付與收尾

- **執行前**確認 Go 1.27、Node、Chrome、Docker 主機及路徑。每項任務在執行主機的 `~/workspace/tests/pointer/<任務>/<本次識別>/` 使用隔離副本，核對實體路徑。此機的 `~/workspace/pointer` 是指向原始碼的符號連結。依賴、編譯、快取、暫存及報告都留在任務目錄。Docker 資料使用 daemon 主機該目錄內的絕對路徑 bind mount，核對實際掛載。維持 Dropbox 與 Maestral 原狀。
- **驗收時**從部署後的頁面、API 與工作結果核對預期和實際值。更新[任務表](tasks.md)的任務卡與里程碑，追加版次、執行命令、結果、缺口、證據位置及下一項。依實測範圍更新[上線驗收表](requirements/release.md)，再改本頁首段與開工步驟。M2 通過後接 M3 的 T06。
- **提交前**保留去識別化證據，清理專用容器、網路及可重建資料。依個人規則留下 `KEEP.md` 或 `DELETED_SAFE.md`。每次 commit 前載入 `smart-commit`，完成候選及 staged 機密掃描，只提交本批變更。回報 commit hash、測試結果、未驗證項及收尾狀態。

## M1 已交付與待追蹤事項

`0be8657` 完成 T01，`3559ced` 完成 T02。四組部署、Chrome 本機登入、管理者 MFA、隔離 OIDC、團隊授權與 CD 權限預檢已通過開發驗收。完整紀錄見[任務表](tasks.md)，本機證據在 `~/workspace/tests/pointer/T02/20261223.bW6U2R/evidence/matrix.txt`。

正式企業 OIDC 與候選版 R01、R05 仍待實測。T06 在實際部署交易重驗 CD 範圍與手動登錄資格，T07 驗證申請人不得自批風險接受。修補版建置或單一部署事件不足以結案，還原後須先對帳再處理舊通知。全部 R01～R11 通過後才能標記正式可部署。
