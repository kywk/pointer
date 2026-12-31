# Pointer 部署與驗證

使用本機 Docker Compose（實測 Engine 29.8.2、Compose 5.5.0），建置階段需能下載公開映像與 npm、Go 模組。兩個映像共用同一個不可重用的 VERSION。建置環境為 Go 1.27.5、Node 24.24.0。Vue 3.5 與 Vite 8 的實際版次以鎖檔為準。資料庫使用 PostgreSQL 17.12（Alpine 3.25）、Flyway 13.15.0。

## 手動發布與本機 CI

**目前尚不可正式發布。** 先依[上線驗收表](../docs/requirements/release.md)取得同一候選版的通過證據與核准。以下入口使用 Python 3.11+、本機 Docker Compose 與既有 YAML，不會排程或自動發布。

### 免容器檢查

在[隔離副本](../docs/guides/local-development.md)根目錄執行。先將 `TMPDIR` 指向已確認的專屬工作區絕對路徑。需要 OpenSSL 與支援 `!reset` 的 Compose。測試在本機回環位址啟動短效 HTTPS 服務並建立合成憑證，自動清除，使用無效 Docker socket 解析四種組合，發布參數只交給替身。

```bash
bash -n deploy/check.sh && sh -n deploy/backup.sh && sh -n deploy/roles.sh &&
  sh -n deploy/postgres-bootstrap.sh &&
  TMPDIR="${TMPDIR:?請先指定測試目錄}" python3 -B deploy/tests/release.py
```

完整驗收另見[重跑驗收](#重跑驗收)，會建置映像及啟動容器。

### 設定與預檢

依 [.env.example](.env.example) 由受管環境注入已匯出的變數。使用乾淨的 Bash（清除 COMPOSE_*，不載入 .env），勿開啟命令追蹤。腳本忽略 `.env` 與 `COMPOSE_*`，請先核對 Docker context 指向本機。專案名稱固定且獨占，升級沿用原名、資料庫及 Worker 拓撲。下例用外部資料庫、合併 Worker。

- `VERSION` 使用唯一映像標籤，勿沿用範例值。`PUBLIC_ORIGIN` 填 HTTPS 來源，不帶路徑或尾斜線。OIDC 三欄一起填或全留空。
- `MASTER_KEY` 為 32 個隨機位元組的標準 Base64，只在首次安裝產生，另行託管。明填 `PGHOST`、`PGPORT`、`PGDATABASE`、`PGSSLMODE`。三組帳號與密碼各自不同，帳號用小寫英數、底線或連字號，以小寫字母或底線開頭。
- 外部庫先[分帳](#分開資料庫帳號)，使用 DNS 名稱（保留 db 給內建庫）與 `verify-full`。先在隔離環境確認 Go、Flyway、備份與還原工具都信任簽發者，私有 CA 需另配信任鏈。內建庫改用 `bundled`，設定 db、5432、disable，另備 `PGDATA_DIR`。
- `TLS_DIR` 放入 site.crt 與未加密的 site.key，SAN 必須涵蓋 PUBLIC_ORIGIN 主機，兩檔皆不可為符號連結。私鑰使用 600 或 400 並確認容器可讀。`BACKUP_DIR` 使用專屬異機儲存。掛載目錄須先建立，使用互不包含、無符號連結的絕對路徑。

```bash
project=pointer
options=(--project "$project" --database external)
files=(-f deploy/compose.yaml)
# 外部庫使用私有 CA 時匯出 PG_CA_FILE，並啟用下一行
# files+=(-f deploy/private-ca.yaml)
# 內建庫將上方 external 換成 bundled，並啟用下一行
# files+=(-f deploy/postgres.yaml)
# 分離 Worker 時再啟用下兩行
# options+=(--split)
# files+=(-f deploy/split.yaml)
pointer_compose() {
  docker compose --env-file /dev/null -p "$project" "${files[@]}" "$@"
}
python3 -B deploy/release.py check "${options[@]}"
```

預檢檢查三組帳密、掛載目錄分隔、備份時間（逗號分隔的 HH:MM）及正整數保留天數。在記憶體內用所提供憑證驗證私鑰配對、效期與主機名稱，另執行 `compose config --quiet`。不連服務或建置映像。實際 CA 信任、磁碟與掛載讀寫權限仍需在部署環境驗證。

### 建置並送審

在可信任的建置端使用乾淨的同版原始碼、與部署端相同的平台及獨立的唯一 VERSION。以下步驟不需要正式機密。

```bash
set -euo pipefail
: "${VERSION:?先匯出候選版號}"
docker build --build-arg VERSION="$VERSION" -t "pointer-server:$VERSION" services/server
docker build --build-arg VERSION="$VERSION" -t "pointer-web:$VERSION" apps/web
python3 -B deploy/release.py manifest
```

保存輸出 JSON、Git 版次、平台、掃描與驗收紀錄。JSON 的 `sha256` 涵蓋兩個標籤與本機映像 ID、四份 Compose、部署及備份分帳腳本、整個 db/migrations 目錄。請保持該目錄乾淨，僅放受版控的遷移檔。核准紀錄另列主機、專案、資料庫、Worker 拓撲與受管設定版次。摘要不含環境設定，也無法證明核准者身分。限制 Docker 管理權，從核對到啟動期間禁止並行發布、重新標記或修改檔案。

### 離線交付 / Offline transport

在隔離建置副本執行以下指令。目標端獨立預置相同版次的工具、部署檔和遷移，透過受管管道取得 index.json 摘要。空白 Docker 主機使用 load，預載後用 check。只接受能保留原始摘要引用的 Docker 儲存後端，無法解析時停止，改由受管映像鏡像庫依原摘要預載再 check。不可用標籤代替。封裝不含核准，SBOM 及裁決另行綁定。

Use a clean checkout, unique VERSION and empty destination. Transfer the directory read-only. Provision the same revision independently on the host and obtain the index digest separately. Use load only on a clean engine. If digest references are lost, provision by digest through a trusted mirror and run check. Content comparison grants no approval.

```bash
python3 -B deploy/offline.py export "$BUNDLE" --revision "$(git rev-parse HEAD)" --platform linux/arm64
python3 -B deploy/offline.py load "$BUNDLE" --sha256 "$INDEX_SHA" --platform linux/arm64
python3 -B deploy/offline.py check "$BUNDLE" --sha256 "$INDEX_SHA" --platform linux/arm64
python3 -B deploy/release.py compare --manifest "$BUNDLE/manifest.json"
```

### 受管入口 / Managed entry

正式及回復流程限用[受管主機入口](trust/README.md)。以下手動操作用於隔離診斷，展示受管程序內部使用的命令。直接 apply 不驗章、不持有主機鎖，禁止用於正式發布。試行與補證見[驗收矩陣](../docs/guides/security-acceptance.md)。

Use the managed entry for production and rollback. The manual commands below are for isolated diagnostics only. Direct apply performs neither signature verification nor host locking.

### 核准後操作

1. 部署端先載入驗收過的兩個映像與 Compose 固定摘要的相依映像。用同版程式執行 `python3 -B deploy/release.py manifest` 比對核准 JSON，於停機前完成預檢。保留上一版映像、核准紀錄、設定、主金鑰與遷移檔。
2. 升級時先封鎖流量與外部寫入，依舊版設定停止 web、api 及分離的 worker。等排程備份結束，執行 `pointer_compose exec -T backup /bin/sh /backup.sh now`，確認成功、異機副本及校驗檔，停止 backup。依[復原指南](../docs/guides/backup-and-recovery.md)試還原，請 DBA 核對[舊庫分帳](#分開資料庫帳號)，再升級至 V32。首次安裝使用空庫。
3. 切到核准版設定。從受保護的核准紀錄獨立填入 `APPROVED_VERSION` 與 `APPROVED_SHA256`（JSON 的 sha256 欄，64 位小寫十六進位）。舊指令只提供版本會失敗。切勿直接以部署端即時計算值代替核准值。執行下列命令，任一步失敗即停止，維持流量關閉。

```bash
python3 -B deploy/release.py apply "${options[@]}" --approved-version "${APPROVED_VERSION:?}" \
  --approved-sha256 "${APPROVED_SHA256:?}" &&
  pointer_compose ps -a &&
  python3 -B deploy/verify.py --origin "$PUBLIC_ORIGIN" --approved-version "$APPROVED_VERSION"
```

探針從可直連目標的管理端執行，私有 CA 加上 `--ca-file /path/to/ca.pem`。若入口仍指向舊站，先在管理端將同一 DNS 名稱解析到新站。首次安裝先完成[首次登入](#首次登入)。確認 migrate 成功退出（V32）、兩個端點回 200 與 ready、status 的 version 及網頁版本符合核准版。再核對登入、Worker 心跳、來源更新、備份紀錄與通知佇列，才恢復流量。Compose 等待上限 180 秒，逾時不代表遷移已停止。

**失敗回復**　先用 `pointer_compose logs --tail 100 migrate api web backup` 查核，分離時另查 worker。確認遷移已停止，阻止新舊程序同時寫入。只有確認資料與舊版相容且遷移未變時，才可用舊版設定、映像、核准版號與對應摘要重新執行上述操作。其餘情況保留原庫，依[從備份還原](#從備份還原)用舊版檔案還原到新空庫、執行 migrate 與 recover，將該節啟動步驟換成上述 apply，核對待送通知與中斷後資料再切流。禁止直接降版 schema 或清除原資料目錄。

## 部署改善待辦

依[資安落地清單](../docs/guides/security-rollout.md)指派責任與核對證據。

依[開發交接](../docs/tracking/handoff/handoff.md)安排優先順序，進度統一記在[上線驗收表](../docs/requirements/release.md#發布條件與證據)。同一候選版的 R01～R11 全數通過並取得核准後才能發布。

**驗證界線**　本次發布入口僅驗過腳本語法、合成設定、Compose 靜態解析、命令替身與本機合成 HTTPS。未建置映像、啟動容器或部署，未重跑 Go、資料庫、OpenAPI、瀏覽器、實機健康探針及下列實機驗收。舊版數據僅供比較。

### P0　正式發布前完成

| 風險 | 驗收條件 |
| --- | --- |
| **負載與派送延遲**　[T15](../docs/tracking/devlog/tasks.md#t15) 主機受干擾，列表與首頁 P95 分別為 3.177、4.613 秒，千服務首次派送耗時 70.1 秒。 | 依[參考負載](../docs/requirements/release.md#可重現的參考負載)，確認主機閒置率達 80% 後，以獨立壓測端模擬 50 人並行 30 分鐘。記錄錯誤並核對命中集合，列表與首頁 P95 分別 ≤ 2、3 秒，比對 ≤ 5 分鐘，首次實際派送 ≤ 60 秒。另追查千份清冊載入從 353 增至 1,437 秒的原因。 |
| **映像弱點與帳號越權**　T14 的 36 項高風險、1 項重大尚未裁決。直接使用外部庫 Compose 仍須人工確認密碼互異。 | [重掃候選映像](#部署前掃描映像)，逐項修補並複驗或留下風險裁決。依[分帳設定](#分開資料庫帳號)驗證三組帳密各異，保留應用帳號修改稽核紀錄及備份帳號寫入業務資料遭拒的證據。 |
| **升級停機與資料復原**　V15 鎖表及[後續重算](#從-v15-升級到-v22)可能超出維護窗，小量還原無法推估正式規模。 | 用正式規模副本量測 WAL、磁碟峰值與停機時間，確認容量及維護窗足夠，核對舊清冊重新匯入結果。由另一人依[還原流程](#從備份還原)將異機備份還原到空庫，核對主金鑰、資料、待送通知及重新登入，實測 RPO ≤ 24 小時、RTO ≤ 4 小時。 |
| **實機整合**　模擬端點無法證明身分隔離、實際送達及資料外送範圍。 | 兩環境用同批映像從空機部署。連網端逐一驗證來源直連與代理、企業 OIDC、授權收件端及通知內容，對照 AI 停用、OpenAI 相容 API、Corgi 的判定與外送內容。隔離端斷網驗證完整及增量匯入、比對、通知與還原對帳。同版重驗 R03、R04、R09，逐項保存去識別化證據。 |

### P1　判定與維運

- **公告未涵蓋的版本**可能影響疑似清單。由產品負責人確認[列入與覆核規則](../docs/requirements/mvp.md#如何判定影響)，以合成案例核對[判定畫面](#查看風險判定)能區分版本未涵蓋、資料不足、明確排除與比對失敗。
- **背景作業停擺**時，網站探針仍可能正常，備份排程查詢失敗也會略過該輪。為 Worker 心跳、來源延遲、通知佇列、異機備份距上次成功時間與磁碟餘量設定外部告警。演練停擺及主要通知管道失效，確認值班人員仍能收到告警並核對恢復時間。

### P2　交付追溯

Web 建置會更新套件。保留 manifest 與同版驗收結果，將摘要納入簽章核准流程，抽查能逐一對回部署產物。若將[免容器檢查](#免容器檢查)納入合併條件，驗證失敗時會阻擋合併，通過後仍須[人工核准發布](#核准後操作)。

## 在空白環境啟動

以下從儲存庫根目錄執行，使用全新專屬目錄與自簽測試憑證。正式內網須改用企業簽發的 TLS 憑證、受管密鑰及固定資料路徑，設定對應的 BIND_ADDRESS 和防火牆。請勿把密鑰或實際設定檔放進儲存庫。

```bash
set -eu
umask 077
export PGHOST=db PGPORT=5432 PGDATABASE=pointer PGUSER=pointer PGSSLMODE=disable
export BIND_ADDRESS=127.0.0.1 HTTPS_PORT=8443
base="$HOME/workspace/tests/pointer/demo"
mkdir -p "$base"
test "$(realpath "$base")" = "$base"
run=$(mktemp -d "$base/demo.XXXXXX")
export TMPDIR="$run"
mkdir -p "$run"/docker/{tls,db,backups}
export TLS_DIR="$run/docker/tls" PGDATA_DIR="$run/docker/db" BACKUP_DIR="$run/docker/backups"
export VERSION="$(git rev-parse --short HEAD)" PGPASSWORD="$(openssl rand -hex 24)"
export APP_PGUSER=pointer_app APP_PGPASSWORD="$(openssl rand -hex 24)"
export BACKUP_PGUSER=pointer_backup BACKUP_PGPASSWORD="$(openssl rand -hex 24)"
export MASTER_KEY="$(openssl rand -base64 32)" PUBLIC_ORIGIN=https://localhost:8443
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout "$TLS_DIR/site.key" -out "$TLS_DIR/site.crt"
pointer_compose() {
  docker compose --env-file /dev/null -p "pointer-$VERSION" -f deploy/compose.yaml -f deploy/postgres.yaml "$@"
}
pointer_compose build api web
pointer_compose up -d --no-build
pointer_compose ps
pointer_compose logs migrate api
curl --retry 12 --retry-connrefused --retry-delay 1 --fail --cacert "$TLS_DIR/site.crt" https://localhost:8443/health/ready
curl --cacert "$TLS_DIR/site.crt" https://localhost:8443/api/v1/status
```

在本機瀏覽器開啟 https://localhost:8443/ 核對版次。開發用自簽憑證需由測試瀏覽器信任。HTTPS 只經 Nginx 對外，資料庫與 Go 服務不發布連接埠。遷移失敗時 Compose 不啟動新 API。資料庫停機或遷移未就緒時，已啟動的 API 保持存活，ready 與 status 回 503。若更新網站後前後端版次不一致，請確認部署版本並重新載入。

- 分開執行時，在函式內的最後一個設定檔之後、參數之前加上 `-f deploy/split.yaml`，可用 `pointer_compose stop worker`、`pointer_compose start worker` 和 `pointer_compose logs worker` 確認啟停。請勿另啟用 split profile。
- 使用既有 PostgreSQL 時，移除 `-f deploy/postgres.yaml`，明確指定 PGHOST、PGPORT、PGDATABASE、PGUSER、PGPASSWORD、PGSSLMODE。主機名稱須可從容器解析，請 DBA 先在專用空庫完成[分帳](#分開資料庫帳號)，既有資料先備份。外部連線應配置受信任的憑證與 verify-full。Flyway 及 Go 共用連線設定。參閱 [.env.example](.env.example)。
- 關閉前以相同設定執行 `pointer_compose down`，不會刪除 bind mount 內的資料。持久部署請妥善保存設定，勿重新產生資料庫密碼或主金鑰。

## 正式主機的容量設定

參考主機為 8 vCPU、32 GiB 記憶體與 SSD，應用程式與 PostgreSQL 同機。實測規模與結果見[任務紀錄](../docs/tracking/devlog/tasks.md)。

| 設定 | 預設 | 32 GiB 主機建議 |
| --- | --- | --- |
| `PG_SHARED_BUFFERS` | 1GB | 8GB |
| `PG_CACHE_SIZE`（只供查詢規劃估算，不占用記憶體） | 3GB | 20GB |

- 預設值需要主機至少有 4 GiB 可用記憶體。更小的測試主機請調低。
- 使用既有 PostgreSQL 時，由資料庫管理者設定 `shared_buffers`、`effective_cache_size`、`work_mem=16MB`，以及 SSD 適用的 `random_page_cost=1.1`。應用程式會在自己的連線關閉 JIT。
- 參考規模的資料庫約 6 GB。每次備份的大小與時間另需估算，請為資料、WAL、30 天備份及更新時的重建預留空間。

## 從 V14 升級到 V15

先備份並安排維護時段，暫停 Pointer 應用程式與背景工作寫入，再執行 Flyway 遷移。V15 會鎖定判定表，回填元件名稱、軟體識別碼並建立風險索引。開發主機上 510,034 筆判定耗時約 10 秒，表與索引由 346 MB 增至 680 MB，包含回填後可重用的空間。正式遷移前另估資料量、WAL、索引建置與備份空間。完成後核對 V15 成功、服務就緒及背景心跳，再開放使用。

## 從 V15 升級到 V22

先備份並安排維護時段。遷移會自動執行，不需手動轉換資料。

1. 設定 `APP_PGUSER`、`APP_PGPASSWORD`、`BACKUP_PGUSER`、`BACKUP_PGPASSWORD`，再執行 `pointer_compose up -d`。做法見[分開資料庫帳號](#分開資料庫帳號)。新版 Compose 缺少任一帳密會拒絕啟動。請先用舊版設定停寫、備份，建立兩個獨立帳號並更新受管設定，再以新版執行遷移及權限拒絕測試。
2. 升級後，背景工作會重新讀取既有的 CVE 與 OSV 公告，並以新規則重新比對所有有效清冊。期間服務頁顯示「清冊比對中」，沒有告警不代表安全。原本因來源互相矛盾而覆核過的項目，若改判為確認命中，須重新覆核，也可能產生新告警。`source.reparse_after` 全部為 null 時，公告已重讀完畢。
3. 舊版比對失敗的工作會自動重跑，漏建的比對工作也會補上。
4. **重新匯入既有清冊。** 作業系統套件的來源套件與 epoch 只在匯入時解析，沿用舊清冊可能漏列漏洞。

V22 會回填部署歷程，建立觸發器時短暫擋住部署回報，CD 可用相同內容重送。正式資料量的遷移與重新比對時間尚未量測，請先以備份副本演練。

## 從 V22 升級到 V28

先備份並安排維護時段。遷移會自動執行（保留 `V19` 空號），新增第二版功能所需資料表與比對效能索引：

- `V23`：服務層級 CI/CD SBOM 推送權杖與建置原始碼座標（`repo_url`、`commit_sha`、`branch`、`source_provider`）。
- `V24`：公開情資受影響功能面（`vulnerable_surface`、`surface_extraction`、`surface_source`）與 `ai.surface` 背景工作類型。
- `V25`：受控分析代理設定（`reachability_setting`）、`agent` 整合憑證類型、程式碼使用判定與分析工作佇列（`code_usage_assessment`、`analysis_job`）。
- `V26`～`V27`：三層總覽聚合索引，以及漏洞合併、SBOM 匯入與清冊比對索引（`vulnerability_merged_into`、`sbom_revision_job`、`component_occurrence_rev_pkg/prod`、`affected_package_rev_pkg`）。
- `V28`：團隊元件清單索引（`component_contained`）。建立期間會擋住清冊匯入。100 萬筆元件的索引約 30 MB，開發主機上約 1 秒內完成，正式規模請先以副本估計。

升級後，系統管理者可在 `/integrations` 建立 `agent` 憑證並於 `/code-analysis` 啟用受控分析代理（未啟用時維持 `off`，不影響第一階段通報）；服務管理者可在服務詳情頁建立與輪替 CI/CD 推送權杖。

## 從 V28 升級到 V31

停寫後備份，先在獨立空庫試還原。V29 回填既有映像的產物欄位並更新部署事實觸發器，V30 保留原環境分類並加入覆寫與版本，V31 保存告警命中證據和修復歷程。請以同規模副本估計鎖定時間和空間，預留重送窗口。

升級後先維持自動回填關閉，核對舊清冊、部署重送、授權與人工結案。需要回復時使用相容備份與舊程式，禁止刪除遷移。詳見 [HP12 演練](../docs/guides/husky-acceptance.md#hp12)。

## 從 V31 升級到 V32

停寫、備份並試還原後執行遷移。V32 新增 `delivery_attempt.dispatched_at`，記錄派送請求完整寫出的時間。舊紀錄保留 NULL，缺值代表沒有寫出證據，勿以 `started_at` 回填。試送後請另核對收件端紀錄，寫出時間無法證明送達。

## 分開資料庫帳號

| 帳號 | 用途 | 權限 |
| --- | --- | --- |
| `PGUSER` | 遷移與還原 | 資料庫擁有者 |
| `APP_PGUSER` | API 與 Worker | 讀寫業務資料。稽核紀錄只能新增，以及更新結果欄位，不能刪除或改寫其他欄位 |
| `BACKUP_PGUSER` | 備份 | 唯讀，另可寫入備份紀錄 |

三組帳號與密碼須各自不同。帳號最長 63 位元組，內建庫保留 `postgres` 和 `pg_*`。

- **全新內建庫**　只有空的 `PGDATA_DIR` 會執行 `postgres-bootstrap.sh`。初始化以 `postgres` 建立三個非超級使用者帳號，將專用資料庫交給 `PGUSER`，並在開放 TCP 前清除 `postgres` 密碼。本機 socket 使用 peer，TCP 使用 SCRAM-SHA-256。
- **既有內建庫**　原地升級會跳過初始化，沿用原有驗證方式。請 DBA 先確認三帳可登入且權限符合用途。舊 `PGUSER` 若為超級使用者，不會自動降權。要改用低權限擁有者，請依[舊庫搬遷步驟](postgres-bootstrap.md)停寫、做邏輯備份並還原至全新內建庫，保留舊庫供回復。
- **外部庫與密碼輪替**　外部庫由 DBA 預建三帳。兩種部署都由 DBA 輪替密碼並同步受管設定。
- **遷移前**　確認 `PGUSER` 擁有資料庫且能在 `public` 建立物件。應用與備份帳號均不得是擁有者角色的成員，也不得具有 `SUPERUSER`、`CREATEDB`、`CREATEROLE`、`REPLICATION` 或 `BYPASSRLS`。內建庫的 `roles.sh` 僅檢查帳密、登入與上述權限，失敗時請 DBA 處理後再執行遷移。
- **遷移後**　Flyway 每次執行 `afterMigrate.sql` 重新授權，還原副本也適用。

## 自動重啟與健康檢查

服務異常結束或主機重新開機後，容器會自動重啟。以 `docker stop` 或 `docker kill` 手動停止的容器不會自動啟動。`api` 與 `web` 有健康檢查，狀態見 `pointer_compose ps`。Worker 沒有 HTTP，因此沒有健康檢查，請以日誌與來源是否按時更新判斷。心跳日誌只在啟動及恢復正常時輸出一次。

**以請求編號追查**　錯誤訊息的 `requestId` 與回應標頭 `X-Request-Id` 相同。API 日誌的格式為 `request failed id=… method=… route=… status=… class=… sqlstate=…`，網站日誌另記錄 5xx 的上游狀態與耗時。兩者都不含路徑參數、查詢字串與使用者位址。

```bash
pointer_compose logs api web | grep '<requestId>'
```

API 無法連線或逾時時，網站回傳 JSON 格式的 502 或 504。`/assets/` 的檔案可長期快取，首頁每次都會重新確認版本，因此更新後不需清除瀏覽器快取。

## 更新基底映像

Dockerfile 與 Compose 以摘要固定映像，不會自動取得新版。更新時以 `docker buildx imagetools inspect <映像>:<標籤>` 取得索引摘要，同步修改 Dockerfile、Compose 與 check.sh，再重新掃描並驗收。`pointer-web` 建置時仍會更新系統套件，因此相同摘要在不同時間建置的內容可能不同。

## 部署前掃描映像

`pointer-server` 只含程式與憑證清單，`pointer-web` 建置時會更新系統套件。PostgreSQL 與 Flyway 使用官方映像，發布後仍可能出現已有修補的漏洞。部署與驗收固定使用相同的映像摘要。在隔離掃描機安裝經核准的 Trivy CLI，使用測試設定定義上方 pointer_compose，載入全部候選映像並更新弱點資料庫。下列指令列出所有嚴重度的發現項目，須另行裁決，結束碼 0 不代表沒有弱點。升級時應一併更新 Compose、外部資料庫測試與 check.sh 中的摘要，再重跑驗收。**本候選版仍禁止發布**，剩餘弱點須由使用者或資安團隊裁決，詳見[上線驗收表](../docs/requirements/release.md)。

```bash
set -eo pipefail
images=$(pointer_compose config --images | sort -u)
test -n "$images"
while read -r image; do
  trivy image --image-src docker --scanners vuln "$image"
done <<< "$images"
```

## 首次登入

使用單獨的管理帳號。在可信任的管理終端和密碼管理工具中產生隨機密碼與獨立 TOTP 設定金鑰（20 個隨機位元組編成 32 個大寫 Base32 字元，無等號），先把金鑰加入驗證器。設定 SHA-1、六位數、30 秒，主機與驗證器需校時。以下接續同一個 shell，從標準輸入傳給容器，避免密碼與金鑰進入命令列、歷史或日誌。

```bash
python3 -Bc '
import getpass, json, sys
print("管理帳號 ", file=sys.stderr, end="", flush=True)
name = input()
password = getpass.getpass("密碼（至少 12 字元） ")
totp = getpass.getpass("TOTP 設定金鑰 ")
json.dump(dict(name=name, password=password, totp=totp), sys.stdout)
' | pointer_compose exec -T api /pointer bootstrap
```

僅空帳號表能建立第一位 System Admin。同時執行也只允許一位成功。沒有共用帳號或預設密碼。開啟 PUBLIC_ORIGIN，依序輸入帳密及一次性代碼。工作階段預設 8 小時，可設定 SESSION_TTL。15 分鐘內失敗達 LOGIN_LIMIT（預設 5）後，本機帳號在該時窗內暫停登入，並留下一筆稽核。系統管理者可在「團隊與帳號」解除鎖定。待驗證登入三分鐘失效，頁面會回到帳密步驟。驗證碼容許前後 30 秒的時差，每個只能使用一次。停用帳號、異動授權及強制登出會撤銷工作階段。

1. 在「團隊與帳號」建立付款組與物流組，分別建立團隊負責人。公司角色可複選，各團隊各自指定團隊負責人、開發人員或檢視者。啟用 REQUIRE_MFA 前，先確認所有本機帳號已設定 TOTP。未綁定者可由系統管理者重設補綁，或本人從「登入安全」綁定。
2. 各負責人從「軟體資產」建立自己的專案和服務。付款組可在其中一個服務指定物流組編號，授權不含同專案其他服務。唯主要團隊負責人能變更協作範圍。資安管理者可見公司服務，系統管理者的設定權本身不提供服務明細。
3. 系統管理者可在「整合憑證」登錄、輪替或撤銷憑證。CD 另限管理者可見的服務及指定環境。請以密鑰管理工具產生各自獨立的高熵值，CD 至少 32 字元，發送格式為 `Authorization: Bearer <編號>.<密鑰>`。透過 `POST /api/v1/services/{id}/deployment-access` 與 `{"environment":"test"}` 驗證授權。此端點不新增部署，實際回報見[回報部署狀態](#回報部署狀態)。
4. 重要操作可在「稽核紀錄」核對時間、操作人、動作、目標和結果。工作階段、驗證碼、密鑰不應放入名稱欄位。保護容器管理權限，勿匯出含實際環境變數的 Compose 設定。

### 變更或救回登入要素

- **本人變更**　從頁首的「登入安全」變更密碼或驗證器，需輸入目前的密碼與驗證碼。完成後所有裝置都要重新登入。
- **管理者重設**　系統管理者可在「團隊與帳號」重設他人的密碼或驗證器，不能重設自己。企業帳號由身分服務管理。
- **主機救援**　唯一的管理者遺失驗證器，或更換主金鑰後無法登入時，在主機上執行 `reset-account`。從標準輸入傳入 `name`，以及 `password`、`totp` 至少一項。更換主金鑰後必須提供 `totp`。稽核紀錄的操作者為 `host`。

  ```bash
  python3 -Bc '
  import getpass, json, sys
  print("帳號 ", file=sys.stderr, end="", flush=True)
  name = input()
  json.dump(dict(name=name, totp=getpass.getpass("新的 TOTP 設定金鑰 ")), sys.stdout)
  ' | pointer_compose exec -T api /pointer reset-account
  ```

### 改名、移轉與停用

系統管理者在「團隊與帳號」維護團隊。專案與服務由負責人在各自頁面，或「軟體資產」下方的「組織維護與停用項目」維護。

- **移轉**　操作者須同時是原團隊與新團隊的負責人，否則由系統管理者執行。原團隊不保留協作權。移轉專案不會改變其中服務的主要團隊。
- **停用條件**　依服務、專案、團隊的順序停用。服務須沒有未結告警，且完整部署快照已確認正式環境沒有執行中的版本。系統不會自動關閉告警。
- **停用後**　服務不再接受清冊與部署回報，也不再比對與告警。停用團隊會移除它的協作授權，重新啟用後須另外授權。
- **CD 憑證**　停用前先撤銷該服務的憑證。停用後憑證無法使用，也不會列出，重新啟用服務時會恢復效力。
- **重新啟用**　依團隊、專案、服務的順序啟用。服務啟用後會重新比對清冊。

## 企業登入和密鑰保管

- PUBLIC_ORIGIN 必須是使用者實際開啟的 HTTPS 來源，含非預設連接埠，結尾不加斜線。設定 OIDC_ISSUER、OIDC_CLIENT_ID、OIDC_CLIENT_SECRET，註冊回呼 `<PUBLIC_ORIGIN>/api/v1/oidc/callback`，啟用 Authorization Code、PKCE S256 及 openid。企業端探索文件、金鑰與 Token 端點需可由 API 連線並驗證憑證。
- 由管理者預先建立 OIDC 帳號，輸入身分服務的 subject。依 issuer 與 subject 對應，不採用電郵自動關聯或遠端角色。依 [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) 與 [go-oidc](https://pkg.go.dev/github.com/coreos/go-oidc/v3/oidc) 驗證簽章、發行者、對象、期限及 nonce。M1 只接受經驗證的 ID Token 中 amr 陣列含 mfa 作為多因素證明。兩個管理角色強制要求，一般企業帳號沿用企業政策，REQUIRE_MFA=true 時也要求此證明。
- MASTER_KEY 使用 32 位元組隨機值的標準 Base64。所有程序注入同一把，與 PostgreSQL 備份分開保管。它用於 AES-256-GCM 加密 TOTP 設定及整合密鑰，也保護短效 OIDC 流程 Cookie。直接改值會讓既有密文無法解密。整合密鑰輪替不替換主金鑰。本機密碼採用 Argon2id，參考 [OWASP 密碼保存建議](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)。
- 網站寫入請帶精確 Origin 及 `X-CSRF-Token`。登入前以 `GET /api/v1/sessions/options` 取得 csrf，登入後改用 `GET /api/v1/me` 的 csrf。使用 Secure、HttpOnly、SameSite=Lax Cookie。API 欄位與錯誤見 [OpenAPI](../contracts/openapi.yaml)。

## 啟用情資來源

遷移會建立 15 個公開來源，全部預設停用，系統不會自行連外。系統管理者可在「情資來源」逐一啟用、調整間隔、立即更新，或新增 HTTPS 來源。

| 資料 | 首次更新 | 之後 |
| --- | --- | --- |
| CVE List | 最近七天的變更 | 依官方變更紀錄逐筆取得 |
| NVD | 分批取得全部歷史。頁面顯示進度，中斷後從下一頁接續 | 依修改時間取得 |
| CISA KEV | 完整目錄 | 每次核對完整目錄。項目移除時標為撤回，筆數驟減時拒收並保留原資料 |
| OSV 各生態系 | 完整壓縮檔 | 依變更清單逐筆取得 |
| RSS、Atom | 目前內容 | 目前內容 |

- **對外連線**　主機需能以 HTTPS 連到各來源。經企業代理時設定 `SOURCE_PROXY`，由代理解析與限制目的地。直連時程式拒絕私有及保留位址。內網鏡像需把主機名稱加入 `SOURCE_INTERNAL_HOSTS`，以逗號分隔。列入的主機一律直接連線，不經代理。重新導向只接受來源本身及事先列出的主機。
- **BleepingComputer**　此來源對程式連線回應 403，維持停用。程式不偽裝瀏覽器。
- **信任等級**　新來源一律為 C 級，只供閱讀與預警。管理者可申請調整，由資安管理者核准後生效。
- **更新逾期**　超過一個間隔再加兩分鐘仍未成功，網站各頁會提示。失敗保留既有資料與最後成功時間。
- **部分內容無法讀取**　RSS 或 Atom 只要有可用項目就算更新成功，拒收筆數另外顯示。CVE、NVD、OSV 會自動重試無法讀取的紀錄，期間標為「部分完成」。
- **下載時限**　60 秒沒有收到資料即中止。整份下載的上限為 2 分鐘，再依檔案大小上限每 256 KiB 加 1 秒。
- **變更紀錄缺少一段期間**　中斷太久，CVE List 的變更紀錄已不含上次更新的時間時，頁面會顯示缺少的期間，來源持續標為逾期。補救方式是停用來源，匯入涵蓋該期間的離線情資包，再重新啟用。
- **暫存空間**　OSV 壓縮檔先存到容器的 `/tmp`，完成後刪除。npm 約 230 MB，請預留 1 GB。

## 在斷網環境更新情資

Pointer 無法連到公開來源時，另找一台連網主機，用 `pointer-cli` 收集情資並製作簽章檔，再以人工移轉匯入。連網主機不需要公司清冊，也不需要資料庫。工具已包含在 `pointer-server` 映像內。

**第一次使用**

1. 在連網主機建立專用目錄與簽署金鑰，記下顯示的指紋。私鑰只有擁有者可讀，請勿帶進內網。

   ```bash
   mkdir -m 700 pointer-intel && cd pointer-intel
   pointer_cli() { docker run --rm -i --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work --entrypoint /pointer-cli "pointer-server:$VERSION" "$@"; }
   pointer_cli key create --private signer.key --public signer.pub
   ```

2. 資安管理者在「威脅情報」的「離線匯入」登錄 `signer.pub` 的內容，並以電話等其他管道核對指紋。
3. 製作完整包。首次需取得 NVD 全部歷史，約需半小時以上。中斷後重跑會從停下的地方接續。

   ```bash
   pointer_cli bundle create --state state --key signer.key --out full.zip
   ```

4. 將 `full.zip` 移入內網，由系統管理者在「離線匯入」上傳。首次匯入約需 10 分鐘，實際時間依主機而定。頁面會分別顯示匯入時間與資料涵蓋日期。

**之後定期更新**

```bash
pointer_cli bundle create --state state --key signer.key --mode incremental --out update.zip
```

- **增量包**　預設接續上一個包。內網漏匯入其中一個時，頁面會顯示目前版本，例如 5，此時以 `--mode incremental --base 5` 重做即可。無法確認版本時改用完整包。
- **來源讀取失敗**　暫時性錯誤會自動重試。仍失敗時不產生檔案，已取得的資料保留至下次。需要先出包時加上 `--allow-stale`，失敗的來源沿用先前的資料與日期。回報 `history_gap` 表示來源的變更紀錄已缺少一段期間，請改用新的狀態目錄重做完整包。
- **自訂來源**　以 `pointer_cli sources` 取得預設清單，修改後用 `--sources sources.json` 指定。內網沒有的來源匯入後為 C 級，需由資安管理者核准才能作為判定依據。
- **來源須維持停用**　內網已啟用連網更新的來源不接受資料包。
- **經代理連線**　`docker run` 加上 `-e SOURCE_PROXY=http://proxy.example:3128`。
- **私鑰由密鑰管理工具保管時**　改用 `--key -`，從標準輸入傳入，不必存成檔案。
- **輪替金鑰**　產生新的一把並登錄公鑰，改用新私鑰出包後，再撤銷舊的。
- **狀態目錄**　`state` 記錄已收集的資料與版本，預留 5 GB，每次使用同一個。遺失時重新製作完整包即可。
- **檔案上限**　內網以 `BUNDLE_MAX_BYTES` 設定，預設 2 GiB，最高 4 GiB。上傳時 API 與 Worker 的 `/tmp` 各需相同大小的空間，資料庫在匯入期間也會暫存一份。

不經 Pointer 驗證檔案時，解壓縮後執行 `openssl pkeyutl -verify -pubin -inkey signer.pub -rawin -in manifest.json -sigfile manifest.sig`，再核對清單內各檔的 SHA-256。

## 閱讀情報與關注主題

啟用來源後即可使用，不需要團隊或清冊。首頁依角色排列待辦與情資。還沒有清冊時顯示「公司風險尚未評估」。

- **威脅情報**　「資安新聞」與「漏洞資料庫」可搜尋 CVE 編號、產品或關鍵字。「已知遭利用」列出 CISA KEV。漏洞詳情列出受影響範圍、修補版本、各來源評分，以及你有權查看的公司影響。
- **待確認情資**　只有媒體報導、尚無審核過的來源佐證。標題提到正在發生的攻擊時，系統另行通知資安團隊，不會因此判定公司服務受影響。
- **關注清單**　可訂閱產品、套件、供應商、關鍵字、技術分類、特定 CVE 或最低嚴重度。團隊負責人可為全體成員建立。有新情資時以站內通知提醒，每份清單每小時最多一則。

## 匯入軟體清冊

主要負責團隊從「軟體資產」開啟該服務的「軟體清冊」，上傳 CycloneDX JSON 1.6 或 1.7，填入建置識別碼與版本。可先用[合成清冊](samples/README.md)試用。頁面列出五類元件的涵蓋程度及缺口，「未知」不代表安全。

- 匯入期間可離開頁面，回到同一頁會接續顯示進度。
- **作業系統套件**　rpm、deb、apk 的公告以來源套件為準。清冊沒有列出時顯示「缺少來源套件」，系統仍以現有名稱比對，但可能漏列漏洞。Syft 不會標示與來源同名的 Debian 套件，因此常顯示為部分列出。
- 檔案上限由 `SBOM_MAX_BYTES` 設定，預設 20971520（20 MiB），最高約 64 MiB。網站伺服器的上限為 64 MiB，超過此值需同時調整 [nginx.conf](../apps/web/nginx.conf)。
- 補登舊版時勾選歷史標記，並填寫停止運行證據，匯入後不會發出預警。沒有證據時仍會預警，可稍後由團隊負責人或資安管理者在清冊頁補登。

## 查看風險判定

清冊匯入或情資更新後，系統在內網自動比對。從「風險判定」可依漏洞、元件、判定及處理時機篩選，也可從服務或清冊頁進入。點開任一筆可看到理由、採用的公告修訂與評分、相依路徑及歷次判定。

| 判定 | 意義與後續 |
| --- | --- |
| 確認命中 | 元件與版本符合公告。CVSS 9.0 以上或已遭利用為「立即處理」，7.0 至 8.9 為「列入每日摘要」，兩者都會開立告警。其餘「持續觀察」 |
| 疑似命中 | 缺版本、只有名稱或 CPE 相符、有平台條件，或可信來源互相矛盾。資安管理者在該頁填寫結論與依據 |
| 確認不受影響 | 公告明確排除此版本，或版本已含修正 |
| 無法判定 | 清冊沒有提供必要資料，不代表安全。請補齊清冊後重新匯入 |

比對失敗時，服務與首頁會標示「比對失敗」，系統管理者會收到「風險比對失敗」通知，每次中斷只通知一次。系統在 5、10、20、40 分鐘後重試，之後每小時一次。請查看 Worker 日誌，恢復前沒有告警不代表安全。

判定只採用 A、B 級來源。來源調整等級、公告修訂或撤回後會自動重算。

資安管理者將「判定」篩選為「疑似命中」後，可勾選多筆並以同一結論覆核，一次最多 100 筆。

## 追查影響與比較清冊

- **從漏洞追查**　漏洞頁的「公司內部影響」列出你有權查看的服務、告警、各環境運行版本，以及從應用程式到受影響元件的引入路徑。清冊沒有相依關係時顯示「相依資料不足」。
- **從服務追查**　「軟體資產」列出專案與服務的未結告警及正式環境版本。服務頁彙整告警、部署、清冊完整度，以及最近 12 個建置的漏洞數與八週告警變化。圖表都可改以表格查看。
- **比較清冊**　在服務頁開啟「比較清冊」，選擇任意兩份。頁面列出新增、已修復、仍存在與無法判定的漏洞，以及元件的版本差異。網址會保留選擇，可直接轉給同事，對方仍須有權查看該服務。
- **查詢元件**　「元件」彙整各服務使用的套件版本，可只看有漏洞者，再展開使用位置與引入路徑。

「已修復」只表示清冊不再命中。正式環境是否已更新，以同一列的部署說明為準。仍有舊版運行、沒有完整快照，或運行版本的清冊不足時，頁面會分別標示。

## 回報部署狀態

從「軟體資產」開啟服務的「部署狀態」，可查看各環境運行的版本、數量、清冊缺口及回報歷程。上線流程先送部署事件，完成後再送完整快照。只有完整快照能證明舊版已退出。

```bash
curl --fail-with-body "$POINTER_URL/api/v1/services/$SERVICE_ID/deployments/snapshots" \
  -H "Authorization: Bearer $POINTER_CD_TOKEN" -H 'Content-Type: application/json' -d '{
  "snapshotId": "rollout-08", "environment": "production", "observedAt": "2026-12-23T02:00:00Z", "complete": true,
  "members": [{"buildId": "pay-1.5", "imageDigest": "sha256:<64 位十六進位>", "count": 10}]}'
```

- **識別碼**　`eventId`、`snapshotId` 請用流程內唯一的值，例如流水線編號。逾時後以相同內容重送，不會重複。`buildId` 需與匯入清冊時相同。
- **觀測時間**　填實際查看平台的時間，並維持主機校時。系統依此時間排序，不看送達順序。
- **沒有 CD 串接時**　主要團隊負責人或資安管理者可在同一頁手動登錄，附上證據。與 CD 回報不一致時標為「部署待確認」。
- **正式環境名稱**　公司使用其他名稱時，以 `PRODUCTION_ENVIRONMENTS` 設定，用逗號分隔。未覆寫的環境於下次回報時套用新預設。服務管理者在服務詳情明確指定的分類優先。
- **自動回填修復**　`AUTO_REMEDIATION` 預設關閉。升級到 V32 並核對部署時間、產物摘要、來源座標與版本比對後，在 API 和 worker 同時設為 `true`。重評時只將證據完整的正式告警標為待驗證，仍需人工結案。關閉後停止新增紀錄，已記錄案件仍檢查證據失效與回滾。

## 處理告警

「告警與處理」預設列出未結案的告警，可依漏洞、狀態、處理時機及負責人篩選。處理者需具備該服務的處理權限，Viewer 只能查看。

1. **接手**　成為負責人並停止未接手計時。需要時改派給有權限的同事。
2. **處理**　開始處理，修復上線後選「提交修復」。備註會記入活動歷程。
3. **結案**　頁面列出尚缺的證據。所有受影響版本退出且完整快照已確認後，才能選「驗證結案」。回滾到受影響版本時，系統另開關聯的新案。

短期無法修補時，主要團隊負責人在處理中的告警申請接受風險，填寫範圍、理由與期限，最長一年。另一名資安管理者核准後生效。漏洞列入 KEV、升為重大或出現新的受影響版本時，需要重新審查。到期未修復會重新開啟。

## 設定通知

站內通知不需設定，登入後從「通知中心」查看。郵件與 Slack 由系統管理者啟用。

1. **登錄密鑰**　在「整合憑證」新增 SMTP 密碼，以及 Slack 機器人權杖（`xoxb-` 開頭）。Slack 應用程式需有 `chat:write` 權限，並加入要通知的頻道。
2. **啟用管道**　在「通知設定」填寫郵件伺服器、寄件地址並選擇密鑰。支援 STARTTLS、TLS 及帳號密碼登入（AUTH PLAIN）。不加密只限不需登入的內網伺服器。
3. **寄送測試**　在同一頁寄給你有權測試的收件端，確認結果為「已送出」。
4. **設定收件人**　在「團隊與帳號」填寫個人信箱。團隊負責人從「通知中心」的「收件設定」加入共用信箱、Slack 頻道編號，或為個別服務另設收件人。資安管理者在同頁設定管理階層群組。

| 時機 | 預設對象 |
| --- | --- |
| CVSS 9.0 以上或已遭利用 | 立即通知負責團隊與資安團隊 |
| 每日 09:00、每週一 09:00（Asia/Taipei） | 各團隊與資安團隊的摘要 |
| 重大告警 4、24、48 小時未接手 | 團隊負責人、資安管理者、管理階層群組 |

- **派送失敗**　系統按 1、5、15、30、60 分鐘重試，之後在站內通知系統管理者。從「通知設定」的「派送紀錄」查看原因並補送，其他管道不會重送。結果為「結果未知」時，請先向收件人確認。
- **對外連線**　Slack 與情資來源共用 `SOURCE_PROXY`。經內部閘道轉送時以 `SLACK_API_URL` 指定 HTTPS 位址，預設為 `https://slack.com/api`。郵件直接連到設定的伺服器。斷網環境可只使用站內通知與內網郵件。
- **瀏覽器彈窗**　使用者需在「通知中心」自行開啟，且只在 Pointer 頁面開啟時顯示。

## 啟用 AI 助理

AI 預設停用。啟用後，系統把公開新聞與公告整理成繁體中文摘要、分類與每日彙整。清冊比對、告警及通知不使用 AI，供應端中斷時照常運作。

1. **登錄密鑰**　系統管理者在「整合憑證」新增類型為 AI 的 API 金鑰。使用 Corgi 時填入 Workspace API Key，需具備該專案的 `discover` 與 `invoke` 權限。不需金鑰的 OpenAI 相容端點可略過。
2. **選擇供應端**　在「AI 助理」選擇一種，填寫位址並儲存。

| 供應端 | 填寫內容 |
| --- | --- |
| OpenAI 相容 API | 基底網址（例如 `https://api.example/v1`）與模型名稱 |
| Corgi | 閘道網址（不含 `/v1`）、專案 ID 或代稱、代理別名。代理須接受 `{"text": "…"}` 並回傳指定的 JSON |

3. **測試**　在同一頁按「測試」。系統送出一篇虛構報導並顯示回覆。

- **位址限制**　只接受 HTTPS。內網端點需先把主機名稱加入 `SOURCE_INTERNAL_HOSTS`，其他位址共用 `SOURCE_PROXY`。
- **用量**　預設 24 小時內最多整理 200 篇，可在設定頁調整。重試會增加實際請求數。
- **送出的資料**　僅限公開文件的文字與編號，不含服務、清冊、部署、告警及來源名稱。詳見[介面契約](../docs/architecture/interfaces.md#ai-助理)。
- **每日彙整**　涵蓋截至「通知設定」每日摘要時間的前 24 小時。當天沒有公開情資時不產生。

## 調整資料保存期限

系統每天清理一次。首次安裝或升級後延後一天才開始，請先到「系統管理」的「資料保存」確認天數。

| 資料 | 預設 |
| --- | --- |
| 歷史清冊 | 2 年 |
| 新聞原文 | 180 天，可為個別來源另設較短或較長的天數 |
| 新聞標題、連結與 AI 摘要 | 3 年 |
| 已結案告警 | 結案後 5 年 |
| 稽核紀錄 | 3 年 |
| 通知與派送紀錄 | 1 年 |
| 背景工作的執行紀錄 | 90 天 |

- **不會清除的資料**　漏洞紀錄、各服務最新的清冊與部署紀錄不設期限。仍在部署、告警未結案或列入稽核保留的清冊，逾期後仍會保留，頁面會列出保留的份數與原因。
- **稽核保留**　資安管理者在同一頁指定服務或單一建置，填寫理由與期限。解除後，逾期資料在下次清理時清除。
- **容器日誌**　由 Docker 主機管理，不在上述設定內。需保留 90 天時，請將 Docker 的日誌驅動設為 `journald`，並在主機設定 `MaxRetentionSec=90day` 與足夠的空間。

## 備份資料庫

`backup` 服務隨系統啟動，預設每天 02:30 與 14:30 備份到 `BACKUP_DIR`，由獨立保存端依政策保留（預設 30 天）。時間依「通知設定」的時區，可用 `BACKUP_AT` 調整。新版寫入端不刪舊檔，`BACKUP_KEEP_DAYS` 只記錄政策，須另設儲存端生命週期與容量告警。一天兩次，是為了讓備份途中中斷時，仍有 24 小時內的資料可用。錯過的時間會在服務恢復後補做。

- **存放位置**　`BACKUP_DIR` 請掛載到另一台主機的儲存空間，並限制存取。備份含公司清冊與告警，其中的整合密鑰已加密。
- **主金鑰**　`MASTER_KEY` 不在備份內。請存放在密鑰管理工具，由不同人員保管。遺失後，整合憑證需重新登錄，本機帳號的驗證器也需以[主機救援](#變更或救回登入要素)重新綁定。
- **其他設定**　環境變數與 TLS 憑證也需另行保管，還原時會用到。
- **查看狀態**　系統管理者在「備份與復原」查看紀錄。超過 26 小時沒有成功時，系統另以通知提醒。
- **立即備份**　升級前執行 `pointer_compose exec backup /bin/sh /backup.sh now`。

## 從備份還原

還原到全新的資料目錄，保留原目錄供查核。以下沿用原來的 `pointer_compose` 與環境變數，從 `BACKUP_DIR` 選擇最新的 `.dump` 檔。

1. 停止原系統，記下中斷時間。原主機已無法使用時，填能確認的最後運作時間。無法確認時省略步驟 4 的 `--stopped-at`。

   ```bash
   pointer_compose down
   export PGDATA_DIR=/srv/pointer/db-restored
   mkdir -m 700 "$PGDATA_DIR"
   ```

2. 啟動空的資料庫並還原。程式先核對檔案的 SHA-256，資料庫不是空的時會拒絕執行。

   ```bash
   pointer_compose up -d --wait db
   pointer_compose run --rm --no-deps restore pointer-20261224T063000Z.dump
   ```

3. 執行遷移。備份來自較舊的版本時，會在此升級。備份不含帳號，請先確認[三個帳號](#分開資料庫帳號)都已就緒。遷移後會重新授權。使用既有 PostgreSQL 時加上 `--no-deps`。

   ```bash
   pointer_compose run --rm migrate
   ```

4. 從密鑰管理工具取回主金鑰，設為 `MASTER_KEY`，再核對待送通知。金鑰不符時指令會失敗，資料不變。

   ```bash
   pointer_compose run --rm --no-deps api recover --stopped-at 2026-12-24T17:20:00+08:00
   ```

5. 啟動服務，由系統管理者開啟「備份與復原」。

   ```bash
   pointer_compose up -d
   ```

6. 逐筆核對「還原後待確認的通知」，再到「通知設定」寄送測試，並確認情資來源恢復更新。

| 備份中的待送通知 | 處理方式 |
| --- | --- |
| 原定在中斷之後才送出 | 未曾送出，自動補送 |
| 告警已結案，或收件人已變更 | 略過 |
| 其他 | 可能已送出，保留給管理者決定補送或略過，並記錄理由與依據 |

- **需要重新登入**　所有工作階段都會失效，因為備份後可能有人被停用或登出。
- **備份之後的異動**　團隊、清冊、部署與處理紀錄需重新登錄或由 CI/CD 重送。重新發現的漏洞會再次通報，即使原系統已通報過。
- **漏掉步驟 4**　服務首次啟動時仍會認出還原的資料庫，並暫停既有的待送通知。之後可再執行步驟 4 補上中斷時間。
- **不支援的情況**　直接複製資料目錄或使用磁碟快照時，系統認不出這是副本，舊通知可能重送。請改用本頁的備份檔。
- **使用既有 PostgreSQL**　請 DBA 先建立空庫並完成分帳，再從步驟 2 的 `restore` 開始。隨附的備份工具為 17 版，伺服器版本更新時請改用該版的 `pg_dump` 與 `pg_restore`。

## 重跑驗收

在本機 Docker 主機安裝 Go 1.27.5 以上（較舊的 Go 會自動下載）、Node 22.24 或 24、npm、Chrome、Python 3.11+、OpenSSL 與 rsync。執行 `bash deploy/check.sh T03`，參數是任務編號（例如 `T03` 或 `M6-load`），決定 `~/workspace/tests/pointer/` 下的目錄。腳本建立隔離副本，同時跑 Go 測試（含真實 PostgreSQL）、OpenAPI 驗證及映像建置，再並行部署四種組合，從 HTTPS 探針、API、瀏覽器與程序日誌驗證。API 回應逐一核對 OpenAPI。第二個獨立 PostgreSQL、合成情資網站、代理、郵件與 Slack 收件端及模擬 AI 供應端由測試設定建立。其中一個部署完全斷網，以離線情資包更新，再與直連及代理的判定逐項比對。另一個部署會刪除資料庫容器，從備份還原到新的資料目錄，並記錄 RPO 與 RTO。測試網路使用 198.18.0.0/16 內未占用的小網段。檢查結束會移除專用容器與網路，成功時移除本次映像，核對掛載後清理副本、暫存、快取與合成資料，保留 `evidence/` 與 `KEEP.md`。失敗時依該次目錄查核，先確認容器與掛載已解除再清理。驗證以簽發測試 Token 的獨立 HTTPS 容器模擬企業端，沒有連線至正式企業 OIDC。

加上 `LOAD=1` 會在功能驗收後，用同一組映像執行同機負載比較，另需約 50 分鐘、20 GB 磁碟與 11 個以上的處理器核心，例如 `LOAD=1 bash deploy/check.sh T14`。資料為 1,000 個服務、500 萬筆元件與 50 萬筆漏洞。50 人同時操作 30 分鐘，期間加入命中 1、100、1,000 個服務的公告，核對速度、命中的服務及首次派送。結果在 `evidence/load.json`。

正式參考負載請先依[分離壓測端說明](tests/load/README.md)準備獨立主機，再於站端執行 `LOAD=1 LOAD_SSH=load-reader bash deploy/check.sh M24-load`。逐告警從第一筆重大通知的 `notice.created_at` 算到首次 `delivery_attempt.dispatched_at`，各組取最慢值。缺值或時間倒置計入 `unsent`。`referenceCandidate=true` 仍須人工覆核。


### 快速定位退化

在隔離副本中先跑 [Vue 單元測試、建置與獨立 UI 回歸](../DESIGN.md#驗收與聯動)。這些檢查獨立於 `check.sh`。以下 Go 測量在 `services/server` 執行，使用獨立的 TMPDIR、GOPATH、GOCACHE，無須資料庫。

```sh
go test ./internal/intelligence -run '^TestIdentities$' -bench '^BenchmarkIdentities$' -benchmem -count=5 -cpu=1
```

三組測資分別為同一份公告提供 1、200、5,000 個相異 CVE。對照每次耗時及配置位元組，保留主機、工具鏈與負載條件。這項測量不含資料庫、網路、版本判定與派送。清冊和公告兩種比對範圍另由含資料庫的 `TestGatherScopesInventoryButNotAdvisory` 驗證，端到端時間仍依參考負載判定。

### 如何分辨連線等待與查詢耗時

驗收用的 `tests/load/limits.yaml` 只在負載 API 開啟 `POINTER_LOAD_TIMING=1`。一般部署預設關閉。回應標頭 `Server-Timing` 的 `pool` 以毫秒表示取得 PostgreSQL 連線的時間，包含建立新連線的成本。查看 `load.json` 中的 `pool`、`slowestAcquisitions` 及 `slowestRequests`，再依 `at`（Unix 毫秒）對照資料庫活動。上游耗時包含取得連線、授權和回應處理，無法直接當作 SQL 執行時間。

要重播排隊情境，可在已執行 `load.py up` 的隔離驗收副本、相同 VERSION 與環境下，於 `down` 前單獨執行 `python3 -B deploy/tests/load/load.py queue`。三輪各發出 40 個耗時與 10 個簡單請求，分組相隔 350 毫秒，簡單請求依序後送、先送、後送。結果寫入 `evidence/queue.json`，不列入 30 分鐘負載百分位數。一般 `LOAD=1` 流程完成後會自動清理，不會執行這個額外情境。

### 同版驗收及裁決 / Preloaded acceptance and review

以隔離副本、乾淨環境及受管 Trivy 快取執行。七天為試行快照上限。KEV 用完整 CISA JSON。裁決檔範本為 `{"format":1,"candidate":"<index SHA256>","items":[]}`，每項欄位見 [tests/risk.py](tests/risk.py)。高、重大、未知及 KEV 需逐項提出有證據的不適用或有期限的核准例外。修復須換候選重掃。另封存 passed.json、原始報告與裁決，將其摘要納入兩站 R11。PR 檢查由管理員設為必要條件。

Use the approved local scanner and fresh databases. Review each finding and bind the report hashes to R11. Freeze both sites' evidence using the row template in tests/risk.py. Missing or expired evidence blocks production. Set VERSION before running. Preloaded mode keeps both images.

```bash
PRELOADED_MANIFEST="$BUNDLE/manifest.json" bash deploy/check.sh M16
python3 -B deploy/risk.py "$BUNDLE" kev.json decisions.json results --sha256 "$INDEX_SHA" --platform linux/arm64
python3 -B deploy/evidence.py evidence.json "$INDEX_SHA" linux/arm64
```
