# Pointer 部署設定指南

[English](../en/guides/deployment-configuration.md) | 繁體中文

本指南整理 Pointer 正式與測試環境的完整部署設定、環境變數規格、安全邊界與容量建議。完整操作指令與首次登入救援另見 [deploy/README.md](../../deploy/README.zh-TW.md)。

> **發布前置提醒**：正式上線前須先完成 [上線驗收表](../requirements/release.md) 內同一候選版的 R01～R11 實機證據與核准。

---

## 1. 四種支援的部署拓撲

正式發布與回復只能使用[受管主機入口](../../deploy/trust/README.zh-TW.md)，下列手動命令限隔離診斷。

所有拓撲皆共用 [deploy/compose.yaml](../../deploy/compose.yaml)，依資料庫與 Worker 拆分方式疊加設定檔：

| 拓撲 | 資料庫 | Worker | Compose 檔案組合 | `deploy/release.py` 參數 |
| --- | --- | --- | --- | --- |
| 單機整合（試用／小型） | 隨附 PostgreSQL | 與 API 同容器（`all`） | `-f deploy/compose.yaml -f deploy/postgres.yaml` | `--database bundled` |
| 隨附庫＋分離 Worker | 隨附 PostgreSQL | 獨立 `worker` 容器 | `-f deploy/compose.yaml -f deploy/postgres.yaml -f deploy/split.yaml` | `--database bundled --split` |
| 外部庫＋合併 Worker | 既有 PostgreSQL | 與 API 同容器（`all`） | `-f deploy/compose.yaml` | `--database external` |
| 外部庫＋分離 Worker（正式推薦） | 既有 PostgreSQL | 獨立 `worker` 容器 | `-f deploy/compose.yaml -f deploy/split.yaml` | `--database external --split` |

- **網路邊界**：僅 `web`（Nginx）對外提供 HTTPS（`${BIND_ADDRESS}:${HTTPS_PORT} -> 443`）；`api`、`worker`、`db` 皆不對宿主機公開連接埠。
- **固定摘要**：基底映像與 Compose 相依映像以 SHA-256 摘要鎖定（PostgreSQL 17.12、Flyway 13.15.0），不會於重啟時漂移。

---

## 2. 完整環境變數對照表

所有變數應由受管環境注入，勿將含實際密鑰的 `.env` 提交進版本庫。範本見 [deploy/.env.example](../../deploy/.env.example)。

### 2.1 映像、網路與掛載目錄

| 變數 | 必填 | 預設值 | 說明與安全規範 |
| --- | --- | --- | --- |
| `VERSION` | 是 | — | 不可重用的映像標籤（例如 Git SHA 或發佈版次）；`api` 與 `web` 須同版 |
| `PUBLIC_ORIGIN` | 是 | — | 使用者實際開啟的 HTTPS 來源（含非預設埠、**結尾不加斜線**），用於 `Origin` 驗證與 OIDC 回呼 |
| `BIND_ADDRESS` | 否 | `127.0.0.1` | 宿主機監聽位址；對內網開放時改為實際內網介面 IP |
| `HTTPS_PORT` | 否 | `8443` | 宿主機 HTTPS 監聽埠 |
| `TLS_DIR` | 是 | — | 掛載至 Nginx `/tls:ro` 的絕對路徑，內含 `site.crt` 與未加密 `site.key`（限擁有者可讀） |
| `PGDATA_DIR` | 隨附庫必填 | — | 隨附 PostgreSQL 資料目錄（絕對路徑、無符號連結、與其他掛載目錄互不包含） |
| `BACKUP_DIR` | 是 | — | 備份輸出目錄（建議掛載異機儲存空間、絕對路徑） |

### 2.2 資料庫連線與三帳分權

| 變數 | 必填 | 預設值 | 說明與安全規範 |
| --- | --- | --- | --- |
| `PGHOST` | 是 | `db` | 資料庫主機 DNS 名稱（`db` 保留給隨附庫） |
| `PGPORT` | 是 | `5432` | PostgreSQL 連接埠 |
| `PGDATABASE` | 是 | `pointer` | 專用資料庫名稱（首次安裝須為空庫） |
| `PGSSLMODE` | 是 | `disable` | 外部庫強制設定 `verify-full`，並確保 Go／Flyway／備份容器信任 CA |
| `PGUSER` / `PGPASSWORD` | 是 | `pointer` / — | 資料庫擁有者，供遷移與還原 |
| `APP_PGUSER` / `APP_PGPASSWORD` | 是 | `pointer_app` / — | `api` 與 `worker` 執行帳號（讀寫業務資料；`audit` 僅允許新增與更新結果欄） |
| `BACKUP_PGUSER` / `BACKUP_PGPASSWORD` | 是 | `pointer_backup` / — | `backup` 執行帳號（唯讀＋寫入備份紀錄） |
| `PG_SHARED_BUFFERS` | 否 | `1GB` | 隨附庫 `shared_buffers`（32 GiB 主機建議 `8GB`） |
| `PG_CACHE_SIZE` | 否 | `3GB` | 隨附庫 `effective_cache_size`（32 GiB 主機建議 `20GB`） |

三組帳號與密碼須各自不同。帳號須符合 `[a-z_][a-z0-9_-]{0,62}`，內建庫保留 `postgres` 與 `pg_*`。

- **全新內建庫**　僅空資料目錄首次初始化時，由 `postgres-bootstrap.sh` 建立三個非超級使用者帳號，將資料庫交給 `PGUSER`，並在開放 TCP 前清除初始帳號 `postgres` 的密碼。
- **既有內建庫**　原地升級會跳過初始化，請 DBA 確認三帳可登入且權限符合用途。舊擁有者的超級使用者權限不會自動移除。要改用低權限擁有者，請依[舊庫搬遷步驟](../../deploy/postgres-bootstrap.md)將邏輯備份還原至全新內建庫。
- **外部庫與密碼輪替**　外部庫由 DBA 預建三帳。兩種部署都由 DBA 輪替密碼並同步受管設定。
- **遷移前**　內建庫的 `roles.sh` 只檢查帳密、登入與權限。擁有者須能在 `public` 建立物件。應用與備份帳號不得是擁有者角色的成員，也不得有 `SUPERUSER`、`CREATEDB`、`CREATEROLE`、`REPLICATION` 或 `BYPASSRLS`。Flyway 每次遷移後都會透過 `afterMigrate.sql` 重新授權。

### 2.3 安全、身分驗證與 OIDC

| 變數 | 必填 | 預設值 | 說明與安全規範 |
| --- | --- | --- | --- |
| `MASTER_KEY` | 是 | — | 32 位元組隨機值的標準 Base64（`openssl rand -base64 32`），用於 AES-256-GCM 加密 TOTP 與整合密鑰；**與資料庫備份分開保管，不可任意更換** |
| `SESSION_TTL` | 否 | `8h` | 工作階段 Cookie（`Secure; HttpOnly; SameSite=Lax`）有效期 |
| `LOGIN_LIMIT` | 否 | `5` | 15 分鐘內本機登入連續失敗上限，達標即鎖定並寫入稽核 |
| `REQUIRE_MFA` | 否 | `false` | 設為 `true` 時強制所有帳號皆須 MFA（系統與資安管理者無論此設定一律強制 MFA） |
| `OIDC_ISSUER` | 啟用 OIDC 時必填 | 空 | OIDC Provider 發行者網址（三欄須同時填寫或同時留空） |
| `OIDC_CLIENT_ID` | 啟用 OIDC 時必填 | 空 | OIDC Client ID（需支援 Authorization Code + PKCE S256 + `openid`） |
| `OIDC_CLIENT_SECRET` | 啟用 OIDC 時必填 | 空 | OIDC Client Secret；回呼網址為 `<PUBLIC_ORIGIN>/api/v1/oidc/callback` |

### 2.4 情資來源、代理、檔案上限、部署與備份

| 變數 | 必填 | 預設值 | 說明與安全規範 |
| --- | --- | --- | --- |
| `SOURCE_PROXY` | 否 | 空 | 對外情資來源、Slack 與公開 AI 端點共用的企業代理網址（如 `http://proxy.example:3128`） |
| `SOURCE_INTERNAL_HOSTS` | 否 | 空 | 逗號分隔之內網白名單主機名稱（內網情資鏡像、內網 AI 或受控分析代理端點）；列入者直連不經代理 |
| `SLACK_API_URL` | 否 | `https://slack.com/api` | 經企業內部閘道轉送 Slack API 時指定的 HTTPS 位址 |
| `PRODUCTION_ENVIRONMENTS` | 否 | `production,prod` | 逗號分隔之正式環境名稱（不分大小寫），決定是否開立正式告警與自動觸發第二階段程式碼分析 |
| `AUTO_REMEDIATION` | 否 | `false` | 完成 V32 證據核對與還原演練後才啟用自動回填 |
| `SBOM_MAX_BYTES` | 否 | `20971520`（20 MiB） | 單份 SBOM 上限（最高約 64 MiB；若調高超過 64 MiB 須同步調整 [apps/web/nginx.conf](../../apps/web/nginx.conf)） |
| `BUNDLE_MAX_BYTES` | 否 | `2147483648`（2 GiB） | 離線情資包上傳上限（最高 4 GiB；API 與 Worker 的 `/tmp` 須各有等量空間） |
| `BACKUP_AT` | 否 | `02:30,14:30` | 每日排程備份時間（依系統「通知設定」時區） |
| `BACKUP_KEEP_DAYS` | 否 | `30` | 備份檔保留天數 |

---

## 3. 預檢與核准發布

使用 Python 3.11+、乾淨的 Bash 與本機 Docker。表列預設值供 Compose 參考，發布腳本要求明填資料庫連線與三組獨立帳密。隨附庫使用 `db`、`5432`、`disable`。憑證 SAN 須符合來源主機，私鑰權限 600 或 400，兩檔均不可用符號連結。靜態預檢會檢查上述條件、效期、備份排程與 Compose 語法。另驗掛載讀寫與實際信任鏈。

依[發布手冊](../../deploy/README.zh-TW.md)建置一次，在建置端匯出 VERSION 後執行 `python3 -B deploy/release.py manifest`，將 JSON 與掃描結果及驗收證據送審。部署端載入同批映像與同版檔案，從受保護的核准紀錄取得版本與摘要。摘要涵蓋映像 ID、部署檔與遷移檔，主機、拓撲與設定須另驗。禁止並行變更。升級前先停流量、停寫、備份並確認可復原。

```bash
options=(--project pointer --database external --split)
python3 -B deploy/release.py check "${options[@]}" &&
  python3 -B deploy/release.py apply "${options[@]}" \
    --approved-version "${APPROVED_VERSION:?}" --approved-sha256 "${APPROVED_SHA256:?}" &&
  python3 -B deploy/verify.py --origin "${PUBLIC_ORIGIN:?}" --approved-version "$APPROVED_VERSION"
```

失敗時維持流量關閉，依[復原指南](backup-and-recovery.md)處理。私有 CA 可在探針加上 `--ca-file`。放行前另核對 V32 遷移、網頁版次、管理者登入、Worker、來源更新、備份與通知送達。詳見[資安落地清單](security-rollout.md)。

---

## 4. 容量與資料庫調校參考

- **參考硬體**：8 vCPU、32 GiB RAM、SSD（同機部署應用與 PostgreSQL，約 1,000 服務／500 萬元件／50 萬漏洞）。
- **外部 PostgreSQL 建議**：`shared_buffers=8GB`、`effective_cache_size=20GB`、`work_mem=16MB`、`random_page_cost=1.1`（應用程式連線已自動 `SET jit=off`，`pgxpool` 預設 `MaxConns >= 32`）。
- **磁碟空間**：參考規模資料庫約 6 GB；請為資料表、WAL、30 天備份、升級至 `V32` 期間的索引重建與 OSV／離線包 `/tmp` 暫存（至少 5 GB）預留充足餘量。

舊版單帳部署先以舊設定停寫及備份，再請 DBA 依上表分帳、更新密鑰並重跑 migrate。缺少應用或備份帳密會使 Compose 拒絕解析。外部庫使用私有 CA 時，將 PG_CA_FILE 設為受管 PEM 公開憑證的絕對路徑，僅限憑證且容器可讀。release.py 自動加上 private-ca.yaml，手動 Compose 須另加 -f deploy/private-ca.yaml。核對 DNS 名稱和 verify-full，逐一測試錯誤 CA 被拒絕。
