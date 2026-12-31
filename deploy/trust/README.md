# 主機發布入口 / Managed release

僅供隔離試行。管理者從可信來源獨立安裝本版工具與部署檔至唯讀目錄，核對完整 Git 版次及執行檔摘要。於 trust 目錄執行 `go build -trimpath -o release-trust .`。將驗證器放入 /etc/pointer-release，該目錄、Python 搜尋路徑與執行環境不得由候選控制。限制 Docker socket 及入口權限。使用無外部套件的受管 Python，清除 PYTHON*、代理及 Docker 環境覆寫。主機僅用 /var/run/docker.sock。禁止從 bundle 匯入程式或接受候選提供的公鑰。

Provision trusted binaries, Python modules and matching deployment files independently. Restrict local Docker access. Keep signing keys off-host. Run only from a trusted installation in a clean environment. Examples of exact wire fields and test signatures are in main_test.go. All files below live in /etc/pointer-release unless otherwise specified.

1. 由獨立管道配送 trust.json，format 1、version 遞增、start/expires 為 UTC Z、keys 含 id、purpose、public（32 bytes hex）、fingerprint（公鑰 SHA256）、revoked（未撤銷填空字串）。先加入新鑰、提高 minimum，再切換簽署，最後以新版本填入舊鑰撤銷時間。撤銷後盤點既有發布，禁止降低版本或重設狀態。
2. host.json 由主機管理員提供，欄位見 main_test.go。clock 為受信校時端最近一次 UTC 校準，五分鐘內有效。topology 為 bundled-all、bundled-split、external-all、external-split。database 為受管庫識別，config 為 public.json 原始摘要，內容只放字串型非機密環境設定，禁止含密碼的 URL。secrets 為密鑰版本代號，受管啟動器只注入該版密鑰。核對主機 ID、環境、資料庫、Docker context、預載映像與掛載。
3. 將驗過的封裝唯讀放在 bundle，另置 evidence.json。簽署端將 host 目標欄位（去掉 clock、minimum）連同 id、candidate（index.json 摘要）、evidence（證據檔摘要）、signer、start、expires、previous、compatibility 寫入 approval.json。核准用 sit 或 production，兩者須與 environment 一致，後兩欄空字串。rollback 另填原操作 UUID 與 unchanged-compatible。對 ASCII Pointer/release/v1、單一 NUL 及原始 JSON 串接後做 Ed25519 分離簽章，approval.sig 為原始 64 bytes。簽署與覆核另管。
4. 首次建立權限 0700 的 /var/lib/pointer-release，state.json 初始為 `{"minimum":1,"pending":null,"done":{},"events":[]}`，依信任基線提高 minimum。先單獨執行 `./release-trust approval.json approval.sig trust.json host.json`，再依下節建立 maintenance.json。私有 HTTPS 信任鏈使用 site-ca.pem，管理端的 PUBLIC_ORIGIN 須以原站名直達目標站。
5. 從受管安裝執行 `python3 -B deploy/managed.py apply`。進入 waiting 後記下操作 ID。實查管理者登入、Worker 業務進度、來源、備份和通知，再填 business.json。欄位為 `operation`、`web`、`schema`、`login`、`worker`、`sources`、`backup` 和 `delivery`。前兩欄填操作 ID 與核准版號，schema 填 `managed.py status` 的 `runtime.schema` 整數，後五欄經人工驗收才填 true。執行 confirm 重驗，成功後由值班主管決定是否開流，另記實際切流時間。
6. 失敗保持停流，以 status 查未決操作。比對實際容器、遷移歷史、寫入者、備份與最後意圖。逾時結果未知。禁止直接重試或刪除 state.json。由主管封存實查證據，獨立寫入僅主管可修改的 resolution.json，內容含 operation、supervisor（代號）、evidence（查核摘要）、closed（true）及 decision。僅允許已證明未寫入 no-write、相容且遷移未變 unchanged-compatible、已還原對帳 restored-reconciled。由主管執行 resolve 取鎖結案並封鎖該核准 ID。相容回復僅能使用綁定該次操作的全新 rollback 核准。無法確認相容時還原至空庫。將遮罩事件送受限稽核庫，接近 64 MiB 前由主管安排受控歸檔，保留核准歷史和信任下限。

正式及回復核准另依[正式覆核](../../docs/guides/security-acceptance.md#正式覆核)安裝 risk/ 與含 risk 摘要的證據索引。Production and rollback require the frozen scan directory at /etc/pointer-release/risk and the SHA-256 of passed.json in the signed evidence index.

## 維護預檢及執行核對

- 值班主管先封鎖流量，維持外部寫入者停用，再設定 `approval` 為核准 JSON 的 SHA-256、`closed` 為 true。`minFreeBytes.backup`、`minFreeBytes.database` 都必須是大於零的整數，以同規模演練的尖峰設定。入口實測備份目錄與隨附庫資料、WAL 的檔案系統，容量共用時加總需求。
- 首次安裝用 `database: "empty"`。隨附庫接受全空的 PGDATA_DIR，已初始化時須單獨啟動 db 供查詢。外部庫及已初始化的隨附庫須通過 PostgreSQL 唯讀空庫檢查，並且沒有其他連線或未決的 prepared transaction。保留資料的既有發布使用下一項流程。
- 升級用 `database: "stopped-backed-up"`。人工停用舊 web、API、Worker 及外部寫入者後，記下 `stoppedAt`（UTC，尾碼 Z），再做最後備份。確認異機副本可讀後停止備份排程。填入 `backup.file`（`pointer-YYYYMMDDTHHMMSSZ.dump`）及 `backup.sha256`。入口核對實際容器停止狀態、目前資料庫連線及未決交易、備份格式與校驗檔。同一資料庫的最新備份紀錄須為成功且在停寫後開始。DBA 及值班主管須持續管制寫入來源，直到核對完成並人工開流。
- 外部庫另填 `externalCapacity`。DBA 於資料庫端量測資料、WAL 及 tablespace 檔案系統，將其中最少的可用位元組填在 `availableBytes`，並附 `measuredAt`（UTC，尾碼 Z，五分鐘內）及 `instance`（`pg_control_system().system_identifier` 與目標庫 OID，以斜線相接）。入口從相同 Compose 網路用擁有者帳號做短效唯讀探針，核對主庫身分、容量樣本與核准連線設定。外部資料庫儲存端的樣本由 DBA 管理。
- 套用與確認時核對實際容器映像、模式、生命週期、bind mount 的來源、目標及讀寫模式，以及備份和建帳的 tmpfs。隨附庫部署過渡期間，可有唯讀的 `deploy/postgres-bootstrap.sh` 到 `/docker-entrypoint-initdb.d/10-pointer.sh` 掛載。HTTPS 版本檢查包含 API 及首頁載入的 Web 模組。已核准的遷移白名單決定 schema，Flyway 歷程須完整吻合且無失敗。Worker 須在預期容器啟動後建立唯一的同版心跳，且至少推進一輪，最近 30 秒內仍有更新。確認時重驗容器啟動時間、資料庫與 Worker 身分。

隨附空庫的 maintenance.json 範例

```json
{
  "approval": "<approval JSON SHA-256>",
  "closed": true,
  "database": "empty",
  "minFreeBytes": {"backup": 1073741824, "database": 4294967296}
}
```

## 外部庫兩拓撲試行

依[受管試行重跑](../../docs/guides/security-acceptance.md#受管試行重跑)預置隔離副本、已預載的候選映像、`sit/bundle` 及 `sit/release-trust`。在其中不含 `local/` 的 src 執行下列指令，TMPDIR 指向同層 tmp。試行會使用本機 Docker、TLS 外部庫、合成核准與隔離的 bind mounts，執行合併與分離 Worker，並確認非空庫與正常路徑。兩組 confirm 都使用合成業務憑據。測試結束會拆除自己建立的容器與測試設定。

```bash
python3 -B deploy/tests/managed_sit.py "$INDEX_SHA" --database external
```

指定 `--database both` 可同時重跑隨附庫兩組。每個試行專案使用獨立名稱。請依[正式覆核](../../docs/guides/security-acceptance.md#正式覆核)另外保存正式業務驗收和人工開流紀錄。
