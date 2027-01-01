# 隨附 PostgreSQL 新庫分帳與舊庫遷移

[English](../docs/en/deploy/postgres-bootstrap.md) | 繁體中文

## 新庫的三組帳號

| 帳號 | 用途 |
| --- | --- |
| `PGUSER`／`PGPASSWORD` | 資料庫與應用物件的擁有者，供 Flyway、還原及唯讀查核。權限限於資料庫所有權，無超級使用者、建立資料庫、管理角色、複寫或繞過列級安全的權限。 |
| `APP_PGUSER`／`APP_PGPASSWORD` | API 和 Worker 使用。遷移後取得業務讀寫權限及受限的稽核寫入權限。 |
| `BACKUP_PGUSER`／`BACKUP_PGPASSWORD` | 備份使用。遷移後取得讀取權限，並可寫入備份紀錄。 |

沿用三組獨立的帳密。新庫保留 `postgres` 給容器內的資料庫管理，三個 Pointer 帳號請沿用小寫英數、底線與連字號的命名規範，並避開 `postgres` 與 `pg_` 開頭的名稱。

全新的 `PGDATA_DIR` 由 PostgreSQL 映像在僅開放 Unix socket 的暫時伺服器上建立三帳並移轉資料庫所有權。`postgres` 透過容器內同名作業系統帳號的 peer 驗證管理，新庫的 TCP 使用 SCRAM。初始化時映像讀取一次性密碼，腳本在開放 TCP 前清除該角色的密碼。DB 健康檢查以 `PGUSER` 的 TCP 登入為準。V15 演練及 `restore --no-deps` 可在 `roles` 服務執行前使用 owner。

`roles` 驗證三組登入和角色權限，分帳及輪替由 DBA 操作。新庫可用 `pointer_compose exec -u postgres db psql -X -U postgres -d "$PGDATABASE"` 進入本機管理工作階段，以 `\password` 輪替對應角色，再同步受管設定。既有資料目錄沿用原庫的管理與驗證方式。

## 既有資料庫轉入分帳新庫

既有 `PGDATA_DIR` 跳過初始化。若原 `PGUSER` 是超級使用者，其權限由 DBA 管理。要改用低權限 owner，請以邏輯備份搬遷到全新隨附庫。若只做原地版本升級，先由 DBA 確認三組帳號已建立、能登入且符合用途。每次 Flyway 遷移仍會重新授予應用與備份帳號的物件權限。

1. 在隔離副本演練，記下原版次、資料目錄、中斷時間和對帳基準。關閉流量，停止 API、Worker 和所有其他寫入來源。由舊版備份服務執行 `pointer_compose exec -T backup /bin/sh /backup.sh now`，核對 `.dump`、SHA-256 檔及備份時間。由原部署保管既有 `MASTER_KEY`。原庫及舊版部署檔保留給回復。
2. 以核准版本設定新 `PGDATA_DIR` 與三帳。選用一個原先不存在的絕對路徑，與舊庫、備份和掛載目錄分開。若舊帳號名稱為 `postgres`，設定新的 owner 帳號即可，還原會以目標 owner 建立物件。保留已核對的 `BACKUP_DIR`，並使用獨立的 Compose 專案演練。

   ```bash
   export PGDATA_DIR=/srv/pointer/db-owner-separated
   mkdir -m 700 "$PGDATA_DIR"
   candidate_compose() {
     docker compose --env-file /dev/null -p pointer-owner-cutover \
       -f deploy/compose.yaml -f deploy/postgres.yaml "$@"
   }
   candidate_compose up -d --wait db
   candidate_compose run --rm --no-deps -T restore "$dump"
   candidate_compose run --rm -T migrate
   ```

   將 `dump` 設為步驟 1 核對過的備份檔名。還原會驗證摘要、要求空庫，並以 `--no-owner --no-privileges` 還原。角色由新庫初始化建立，遷移執行完成後會重建物件授權。
3. 用遷移與還原的同一組 owner 帳密做唯讀查核，確認資料庫歸 `PGUSER` 所有、下列權限欄位為 `f`，並核對叢集識別碼、`flyway_schema_history` 的目標版次與關鍵資料筆數。

   ```bash
   candidate_compose run --rm --no-deps -T --entrypoint psql restore -Xw -v ON_ERROR_STOP=1 <<'SQL'
   BEGIN READ ONLY;
   SELECT current_user, pg_get_userbyid(datdba) AS database_owner,
          rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
   FROM pg_roles JOIN pg_database ON datname=current_database()
   WHERE rolname=current_user;
   SELECT system_identifier FROM pg_control_system();
   SELECT version, success FROM flyway_schema_history ORDER BY installed_rank DESC LIMIT 1;
   COMMIT;
   SQL
   ```

4. 用 app 和 backup 帳號核對授權，確認 app 可新增稽核但無刪除權限，backup 可讀業務資料並能執行備份，但無業務寫入權限。依既有還原流程，以原 `MASTER_KEY` 執行 `recover`，檢查待送通知、重新登入和來源。所有檢查完成後依核准發布流程切換。 [備份與復原指南](../docs/guides/backup-and-recovery.md)
5. 切換前若有失敗，維持停寫，保留目標庫供查核。初始化中斷後映像可能已寫入 `PG_VERSION`，重新演練時另選全新路徑。若需回復，使用保留的舊版與舊庫。切換後若已接受寫入，先封鎖流量並由 DBA 對帳再決定回復點。

## Flyway 連線設定

Redgate 已棄用 `initSql`，通用替代為 `afterConnect` callback。Pointer 使用 pgJDBC 的 `options` 屬性，透過 `FLYWAY_JDBC_PROPERTIES_options` 在每條連線設定 `pointer.app` 和 `pointer.backup`。屬性值只含角色名稱。現有 `afterMigrate.sql` 直接讀取這兩個值，包含還原後沒有新遷移的執行。外部私有 CA 疊加檔可照常覆寫 `FLYWAY_URL`。 [Flyway initSql 說明](https://documentation.red-gate.com/flyway/reference/configuration/environments-namespace/environment-init-sql-setting) [Flyway JDBC 屬性](https://documentation.red-gate.com/fd/environment-jdbc-properties-namespace-277578928.html) [pgJDBC 連線選項](https://jdbc.postgresql.org/documentation/use/)
