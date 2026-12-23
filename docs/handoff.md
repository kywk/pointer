# Pointer 開工交接

**目前接續點　M1 → T02 可開工。** T01 已通過四種部署組合，見[驗收紀錄](tasks.md)與[部署手冊](../deploy/README.md)。以下保留原始任務邊界。尚未完成登入及授權，不可標記正式發布。

## 最短閱讀路徑

1. 先讀專案與個人規則，再讀[正式規格](requirements/spec.md)的問題、實作與測試決策，查閱[詞彙表](../GLOSSARY.md)。
2. 讀[開發計畫](implementation-plan.md)的當批任務與跨任務規則，核對[任務分工](tasks.md)和前置項目。第一批目標是可部署、可登入、可驗證資料隔離。
3. T01 讀[架構總覽](architecture/overview.md)、[架構圖](architecture/pointer-system.html)、[介面契約](architecture/interfaces.md)及[上線驗收表](requirements/release.md)的 R01。核心決策是 [ADR 0001](adr/0001-frontend-backend-monorepo.md)、[0005](adr/0005-go-modular-monolith.md)、[0006](adr/0006-postgresql-job-queue.md)。
4. T02 再讀[登入與權限](requirements/mvp.md)、[安全與維運](requirements/security-operations.md)的 S01～S03、[資料歸屬與授權](architecture/mechanisms.md)。其餘模組按需查閱[使用流程](requirements/experience.md)及[流程圖](architecture/flows.md)。

## 第一批如何動工

### T01　從空儲存庫建立可運行的基礎

- 核對 Git 狀態、現有工具版本、Docker 所在主機與測試路徑。保留使用者變更。選定相容的工具版本並記錄，提交依賴鎖檔與不含密鑰的設定範例。
- 建立 `apps/web/`、`services/server/`、`contracts/`、`db/migrations/`、`deploy/`。先寫 API 狀態及探針契約和外部行為測試，再實作 Go 的 `all`、`api`、`worker` 入口。讓 Worker 的啟動與停止可驗證，API 就緒狀態能反映必要相依是否可用。
- 用 Flyway 建立第一份必要的資料庫遷移。Compose 提供隨附 PostgreSQL 及連接既有 PostgreSQL 兩種設定，前後端同版建置與部署。Vue 3、TypeScript、Vite 的網站透過實際 API 顯示狀態與失敗提示。
- 補上可從乾淨環境重現的建置、啟動、驗證與關閉命令。不要先建立後續功能的假資料頁或宣稱已完成登入。

| T01 最低驗證矩陣 | 隨附 PostgreSQL | 既有 PostgreSQL |
| --- | --- | --- |
| `all` 單程序 | 空庫遷移、就緒、頁面讀取 API、背景程序 | 同樣檢查，確認使用指定資料庫 |
| `api` ＋ `worker` | 兩個程序獨立啟停，頁面可用 | 同樣檢查，確認沒有另啟隨附資料庫 |

另驗證資料庫不可用或遷移未就緒時的失敗行為。既有資料庫模式可用第二個獨立的測試 PostgreSQL 實例驗證，勿連正式資料庫。以上只建立 R01 所需的基礎，完整 R01 還要有登入與背景工作證據。

### T02　建立身分及服務範圍

- 實作本機帳號、TOTP、OIDC、工作階段控制及五個角色。管理權限要求 MFA。準備可重現且無預設共用密碼的初始管理者建立流程。
- 建立團隊、專案、服務與協作授權。驗證付款組與物流組可共讀公開資料，但無法取得對方未授權的服務明細、列表或統計。以身分及服務範圍執行存取控制，不能只隱藏前端入口。
- 建立整合憑證的加密保存、輪替、撤銷與稽核。CD 的服務及環境範圍在本批先驗證授權能力，T06 再用實際部署回報端點重驗。Q50 的風險接受核准由 T07 完成。
- 記錄 S01～S03 的可驗證範圍與缺口。實際 OIDC 或外部服務未就緒時，可用隔離測試端推進，不把模擬結果填成正式整合已通過。

## 測試與交付

- 每項任務使用執行主機的 `~/workspace/tests/pointer/<任務>/<本次識別>/`。先確認實際路徑在 `~/workspace/` 下。`~/workspace/pointer` 可能是指向其他位置的符號連結，不能只看字面路徑。
- 原始碼與受版控的測試程式、設定範例、固定合成測資留在專案。開發依賴、建置結果、快取、暫存、日誌與測試報告放在上述專屬目錄。若工具固定寫回來源樹，改用包含本次變更的隔離副本。
- Docker 資料在 daemon 所在主機的專屬目錄內以絕對路徑 bind mount，核對實際掛載。保留證據後停止本次服務、移除專用容器與網路、清除可重建產物。需要留存時依個人規則使用 `KEEP.md` 或 `DELETED_SAFE.md`。維持 Dropbox 與 Maestral 原狀。
- 回報這一批實際完成、執行命令與結果、未驗證項、產物與收尾狀態。更新[任務表](tasks.md)及本頁接續點。使用者要求提交時，每次建立 commit 前均須載入 `smart-commit` 並完成候選及 staged 機密掃描。
- 按里程碑分批交付。M1 完成時下一項為 M2 的 T03、T04。只有所有上線條件實測通過，才能標記為正式可部署版本。

## 後續不可遺漏的界線

AI 只處理公開情資。清冊及公司版本對應留在內網。歷史標記本身不能免發預警。修補版建置或部署事件本身不能讓正式告警結案。備份還原後不直接重播舊通知。連接埠、具體套件版本、資料表欄位與 API 命名可依實作調整，變更須同步契約、文件及測試。
