# Pointer 部署與驗證

使用本機 Docker Compose（實測 Engine 29.8.2、Compose 5.5.0），建置階段需能下載公開映像與 npm、Go 模組。兩個映像共用同一個不可重用的 VERSION。建置環境為 Go 1.27.5、Node 24.21.0。Vue 3.5 與 Vite 7 的實際版次以鎖檔為準。資料庫使用 PostgreSQL 17、Flyway 13.13.0。

## 在空白環境啟動

以下從儲存庫根目錄執行，使用全新專屬目錄與自簽測試憑證。正式內網須改用企業簽發的 TLS 憑證、受管密鑰及固定資料路徑，設定對應的 BIND_ADDRESS 和防火牆。請勿把密鑰或實際設定檔放進儲存庫。

```bash
set -eu
umask 077
base="$HOME/workspace/tests/pointer/demo"
mkdir -p "$base"
test "$(realpath "$base")" = "$base"
run=$(mktemp -d "$base/demo.XXXXXX")
export TMPDIR="$run"
mkdir -p "$run"/docker/{tls,db}
export TLS_DIR="$run/docker/tls" PGDATA_DIR="$run/docker/db"
export VERSION="$(git rev-parse --short HEAD)" PGPASSWORD="$(openssl rand -hex 24)"
export MASTER_KEY="$(openssl rand -base64 32)" PUBLIC_ORIGIN=https://localhost:8443
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout "$TLS_DIR/site.key" -out "$TLS_DIR/site.crt"
pointer_compose() {
  docker compose -p "pointer-$VERSION" -f deploy/compose.yaml -f deploy/postgres.yaml "$@"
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
- 使用既有 PostgreSQL 時，移除 `-f deploy/postgres.yaml`，明確指定 PGHOST、PGPORT、PGDATABASE、PGUSER、PGPASSWORD、PGSSLMODE。主機名稱須可從容器解析，使用專用空庫及具遷移權限的帳號，既有資料先備份。外部連線應配置受信任的憑證與 verify-full。Flyway 及 Go 共用連線設定。參閱 [.env.example](.env.example)。
- 關閉前以相同設定執行 `pointer_compose down`，不會刪除 bind mount 內的資料。持久部署請妥善保存設定，勿重新產生資料庫密碼或主金鑰。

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

僅空帳號表能建立第一位 System Admin。同時執行也只允許一位成功。沒有共用帳號或預設密碼。開啟 PUBLIC_ORIGIN，依序輸入帳密及一次性代碼。工作階段預設 8 小時，可設定 SESSION_TTL。15 分鐘內失敗達 LOGIN_LIMIT（預設 5）後，本機帳號在該時窗內暫停登入。待驗證登入三分鐘失效。停用帳號、異動授權及強制登出會撤銷工作階段。

1. 在「團隊與帳號」建立付款組與物流組，分別建立團隊負責人。公司角色可複選，各團隊各自指定團隊負責人、開發人員或檢視者。啟用 REQUIRE_MFA 前，先確認所有本機帳號已設定 TOTP。M1 僅在建立帳號時綁定，未綁定者需另建帳號再停用舊帳號。
2. 各負責人從「軟體資產」建立自己的專案和服務。付款組可在其中一個服務指定物流組編號，授權不含同專案其他服務。唯主要團隊負責人能變更協作範圍。資安管理者可見公司服務，系統管理者的設定權本身不提供服務明細。
3. 系統管理者可在「整合憑證」登錄、輪替或撤銷憑證。CD 另限管理者可見的服務及指定環境。請以密鑰管理工具產生各自獨立的高熵值，CD 至少 32 字元，發送格式為 `Authorization: Bearer <編號>.<密鑰>`。透過 `POST /api/v1/services/{id}/deployment-access` 與 `{"environment":"test"}` 驗證授權。此端點不新增部署，實際回報見[回報部署狀態](#回報部署狀態)。
4. 重要操作可在「稽核紀錄」核對時間、操作人、動作、目標和結果。工作階段、驗證碼、密鑰不應放入名稱欄位。保護容器管理權限，勿匯出含實際環境變數的 Compose 設定。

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

4. 將 `full.zip` 移入內網，由系統管理者在「離線匯入」上傳。頁面會分別顯示匯入時間與資料涵蓋日期。

**之後定期更新**

```bash
pointer_cli bundle create --state state --key signer.key --mode incremental --out update.zip
```

- **增量包**　預設接續上一個包。內網漏匯入其中一個時，頁面會顯示目前版本，例如 5，此時以 `--mode incremental --base 5` 重做即可。無法確認版本時改用完整包。
- **來源讀取失敗**　暫時性錯誤會自動重試。仍失敗時不產生檔案，已取得的資料保留至下次。需要先出包時加上 `--allow-stale`，失敗的來源沿用先前的資料與日期。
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
- **正式環境名稱**　公司使用其他名稱時，以 `PRODUCTION_ENVIRONMENTS` 設定，用逗號分隔。變更後於下次回報該環境時生效。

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

## 重跑驗收

在本機 Docker 主機安裝 Go 1.27、Node 22.24 或 24、npm、Chrome、Python 3.11+、OpenSSL 與 rsync。執行 `bash deploy/check.sh T03`，參數是任務編號，決定 `~/workspace/tests/pointer/` 下的目錄。腳本建立隔離副本，同時跑 Go 測試（含真實 PostgreSQL）、OpenAPI 驗證及映像建置，再並行部署四種組合，從 HTTPS 探針、API、瀏覽器與程序日誌驗證。API 回應逐一核對 OpenAPI。第二個獨立 PostgreSQL、合成情資網站、代理、郵件與 Slack 收件端及模擬 AI 供應端由測試設定建立。其中一個部署完全斷網，以離線情資包更新，再與直連及代理的判定逐項比對。測試網路使用 198.18.0.0/16 內未占用的小網段。檢查結束會移除專用容器與網路，成功時移除本次映像，核對掛載後清理副本、暫存、快取與合成資料，保留 `evidence/` 與 `KEEP.md`。失敗時依該次目錄查核，先確認容器與掛載已解除再清理。驗證以簽發測試 Token 的獨立 HTTPS 容器模擬企業端，沒有連線至正式企業 OIDC。
