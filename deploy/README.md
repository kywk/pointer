# Pointer 部署與驗證

使用本機 Docker Compose（實測 Engine 29.8.2、Compose 5.5.0），建置階段需能下載公開映像與 npm、Go 模組。兩個映像共用同一個不可重用的 VERSION。建置環境為 Go 1.27.5、Node 24.21.0。Vue 3.5 與 Vite 7 的實際版次以鎖檔為準。資料庫使用 PostgreSQL 17、Flyway 13.13.0。

## 在空白環境啟動

以下從儲存庫根目錄執行，使用全新專屬目錄與自簽測試憑證。正式內網須改用企業簽發的 TLS 憑證、受管密鑰及固定資料路徑，設定對應的 BIND_ADDRESS 和防火牆。請勿把密鑰或實際設定檔放進儲存庫。

```bash
set -eu
umask 077
base="$HOME/workspace/tests/pointer/T01"
mkdir -p "$base"
test "$(realpath "$base")" = "$base"
run=$(mktemp -d "$base/demo.XXXXXX")
export TMPDIR="$run"
mkdir -p "$run"/docker/{tls,db}
export TLS_DIR="$run/docker/tls" PGDATA_DIR="$run/docker/db"
export VERSION="$(git rev-parse --short HEAD)" PGPASSWORD="$(openssl rand -hex 24)"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout "$TLS_DIR/site.key" -out "$TLS_DIR/site.crt"
pointer_compose() {
  docker compose -p "pointer-$VERSION" -f deploy/compose.yaml -f deploy/postgres.yaml "$@"
}
pointer_compose build api web
pointer_compose up -d --no-build
pointer_compose ps
pointer_compose logs migrate api
curl --cacert "$TLS_DIR/site.crt" https://localhost:8443/health/ready
curl --cacert "$TLS_DIR/site.crt" https://localhost:8443/api/v1/status
```

在本機瀏覽器開啟 https://localhost:8443/ 核對版次。開發用自簽憑證需由測試瀏覽器信任。HTTPS 只經 Nginx 對外，資料庫與 Go 服務不發布連接埠。遷移失敗時 Compose 不啟動新 API。資料庫停機或遷移未就緒時，已啟動的 API 保持存活，ready 與 status 回 503。若更新網站後前後端版次不一致，請確認部署版本並重新載入。

- 分開執行時，在函式內的最後一個設定檔之後、參數之前加上 `-f deploy/split.yaml`，可用 `pointer_compose stop worker`、`pointer_compose start worker` 和 `pointer_compose logs worker` 確認啟停。請勿另啟用 split profile。
- 使用既有 PostgreSQL 時，移除 `-f deploy/postgres.yaml`，明確指定 PGHOST、PGPORT、PGDATABASE、PGUSER、PGPASSWORD、PGSSLMODE。主機名稱須可從容器解析，使用專用空庫及具遷移權限的帳號，既有資料先備份。外部連線應配置受信任的憑證與 verify-full。Flyway 及 Go 共用連線設定。參閱 [.env.example](.env.example)。
- 關閉前以相同設定執行 `pointer_compose down`，不會刪除 bind mount 內的資料。持久部署請妥善保存設定，勿重新產生資料庫密碼。

## 重跑驗收

在本機 Docker 主機安裝 Go 1.27、Node 22.24 或 24、npm、Chrome、Python 3.11+、OpenSSL 與 rsync。執行 `bash deploy/check.sh`，會在上述 workspace 下建立隔離副本，跑 Go 測試與靜態檢查、驗證 OpenAPI、建置映像，逐組建立空庫並從 HTTPS 探針、瀏覽器與程序日誌驗證四種組合。第二個獨立 PostgreSQL 由測試設定預先建立。檢查結束會移除專用容器與網路，成功時移除本次映像。保留 evidence 內的摘要，確認已解除掛載且不再需要後清理該次副本、暫存和測試資料。
