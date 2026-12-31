# Pointer 清冊 CLI

在受控的 CI 工作區使用 Python 3.11 以上版本，只需標準函式庫。將本目錄複製到隔離測試目錄，排除 `local/`，並將暫存與快取指向該處。以下命令在副本內執行。每個服務、每次建置使用獨立設定及新的輸出目錄。

## 四棧離線試跑

在乾淨副本執行以下指令。固定清冊只含少量已知元件，供斷網演練，不能當作發布證據。無需安裝建置工具、cdxgen 或提供憑證。

```sh
./examples.sh prepare fixed
python3 -B -m unittest -v
```

| 來源 | 設定 | 必須命中的 PURL（忽略 qualifiers 與 subpath） |
|---|---|---|
| spring | config.example.yaml | pkg:maven/org.springframework.boot/spring-boot@3.3.0、pkg:maven/org.springframework/spring-core@6.1.8 |
| vue | config.vue.json | pkg:npm/vue@3.5.22、pkg:npm/vite@7.1.12（開發） |
| node | config.node.json | pkg:npm/is-odd@3.0.1、pkg:npm/is-number@6.0.0（間接） |
| go | config.go.json | pkg:golang/github.com/google/uuid@v1.6.0 |

config.example.yaml 採 YAML 1.2 的 JSON 子集，CLI 只讀這個子集。保留舊入口 config.example.json。來源目錄相對於設定，sbom 和 jar 相對於來源。單棧可執行以下指令，其他棧依表替換設定與輸出目錄。

```sh
python3 -I -B pointer.py validate config.example.yaml check-42
python3 -I -B pointer.py prepare config.example.yaml orders-42
```

validate 只查既有檔案。prepare 保留有效 1.6／1.7 原始位元組和 build.json、result.json。檢查 SHA-256、來源衝突、元件版本、依賴引用及 expected 全部項目，未驗完整 JSON Schema。錯版或資料不足即停止，只有缺檔才補產 1.6。實際使用由可信 CI 寫入核准的 HTTPS API、服務 ID、憑證別名、來源座標、發布產物摘要與清冊摘要，替換所有示例值。每個服務與工作區各自配置，來源附件不得控制目的地、CLI 或密鑰。先查核清冊不含秘密。

## 建置與實際補產

以下在另一份乾淨副本執行，將專用測試根目錄的絕對路徑設為 ROOT。先在可連核准套件庫的建置區預熱。使用 Node 22.24.0、npm 10.9.9、JDK 21、Maven 3.9、Go 1.27.5。npm registry 使用三份 package-lock.json，Maven Central 使用 Spring Boot parent，Go proxy 使用 go.mod 和 go.sum。保留同平台的 npm 快取、完整 tool/node_modules、Maven 倉庫（含外掛）、Go 模組快取與工具鏈。

```sh
export HOME="$ROOT" TMPDIR="$ROOT" npm_config_cache="$ROOT/npm"
export GOMODCACHE="$ROOT/modules" GOCACHE="$ROOT/gocache"
export MAVEN_OPTS="-Duser.home=$ROOT -Djava.io.tmpdir=$ROOT -XX:-UsePerfData"
npm ci --prefix tool --ignore-scripts --no-audit --no-fund
(cd spring && mvn -B package && jar tf target/orders-1.0.0.jar | grep BOOT-INF/lib)
(cd vue && npm ci && npm run build && tar -czf "$ROOT/storefront.tgz" dist)
(cd node && npm ci --omit=dev && npm ls --omit=dev --all && npm pack --pack-destination "$ROOT")
(cd go && go mod download && go build -o "$ROOT/agent" . && go version -m "$ROOT/agent")
```

斷網重建加 npm ci --offline、mvn -o、GOPROXY=off，缺快取先補齊。補產在無憑證、禁止外連的隔離工作執行。以下從上一步副本挑選輸入，不帶固定清冊、node_modules 的符號連結或其他工作區。保留同次建置的 JAR 與 Go 快取。

```sh
export PATH="$PWD/tool/node_modules/.bin:$PATH"
mkdir "$ROOT/scan"
rsync -a --exclude=local/ --exclude=bom.cdx.json --exclude=node_modules/ --exclude=dist/ \
  pointer.py examples.sh config.* spring vue node go "$ROOT/scan/"
cd "$ROOT/scan"
./examples.sh generate generated
```

- cdxgen 11.11.0 掃描 Maven 打包的可執行 JAR，核對 BOOT-INF/lib 間接依賴。單獨的薄 JAR 不足。離線時若將 spring-boot、spring-boot-autoconfigure 或 spring-boot-jarmode-tools 誤歸為 org.springframework，CLI 會交叉核對封裝內的 Maven starter parent、內嵌 JAR 路徑、類別命名空間、模組名稱及版本。證據一致才校正群組與 PURL，保留原始 bom-ref。證據不足時回報 incomplete_bom。
- npm 以各專案鎖檔為界，依 dev 標記 npm:development。Vue 要帶建置依賴，Node 要用 npm ls 比對實際發布樹，不能只交 dist 或混掃其他 workspace。
- Go 以 go.mod、go.sum 與本機快取解析。根模組版本空白時以建置版本補入。此例無 replace，實際發布先對照 go version -m 的替代模組及版本，更新 expected，無法證明時停送。動態載入、作業系統套件及未解析私有依賴仍屬未知。
- 補產標準輸出的 sbomSha256 經可信 CI 通道交給對應服務上傳步驟的 POINTER_GENERATED_SHA256，勿採信待驗附件。若工具、版本或必要元件缺失，保留失敗原因。工具的 secure mode 不能取代容器或網路隔離。

## 上傳與續查

只在授權步驟注入 tokenEnv 指定的服務權杖。內部 CA 可用 SSL_CERT_FILE。CLI 不跟隨重新導向，忽略回應中的 Location。CI 將此步驟設為允許失敗，保留受限存取的輸出以供補送。

```sh
# 以下各行分屬不同授權工作，使用 prepare 的固定清冊輸出。補產時換成 generated。
python3 -I -B pointer.py upload config.example.yaml fixed/spring --timeout 60
python3 -I -B pointer.py upload config.vue.json fixed/vue
python3 -I -B pointer.py upload config.node.json fixed/node
python3 -I -B pointer.py upload config.go.json fixed/go
# 已知 jobId 時只查詢，例如 8
python3 -I -B pointer.py poll config.example.yaml fixed/spring 8 --timeout 60
```

- upload 驗證附件後傳送 multipart，先保存 202 的識別碼，再查詢同服務的工作。外部 buildId 在 build.json，result.json 的 buildId 是 Pointer 數字編號。
- 連線失敗、408、429、5xx 共最多重試三次。若未取得受理回應，用原設定及原目錄重跑 upload。401、403、409 先查授權或建置衝突。
- 已受理後逾時用原權杖身分及 jobId 續查。404／405／501 記為 poll_unavailable，可能是舊服務或工作不可見。保留最後已知狀態。failed 統一顯示 ingest_failed，不回印伺服器文字或任意錯誤碼。completed 只代表匯入完成。成功回傳 0，有 reason 時回傳 1。
- 在隔離副本執行 `python3 -B -m unittest -v`。mock 只監聽本機隨機埠，測試替換 HTTPS 連線與 cdxgen，未涵蓋 TLS、實際補產及 Pointer 授權。

## 產物與部署

非容器建置在 build 中以 artifactType（jar、war、archive、package、binary）及 artifactDigest 取代 imageDigest。由可信建置步驟對實際交付檔案計算 SHA-256，寫成 sha256: 加 64 位小寫十六進位。容器可沿用 imageDigest 或使用 image 類型，雙寫須一致。

只在 CD 成功後執行。另備 cd.json，包含 schemaVersion、api、serviceId、environment、cdTokenEnv（服務與環境專用的 CD 憑證環境變數名稱）。在每次部署的獨立目錄放入可信上游提供的 deployment.json，使用 OpenAPI DeploymentEvent 或 DeploymentSnapshot 原始請求格式。依實際證據擇一執行。

```sh
python3 -I -B pointer.py event cd.json rollout-42
python3 -I -B pointer.py snapshot cd.json observation-43
```

deployedAt 放在事件或各快照成員，未知時省略。只有涵蓋全部版本與數量才填 complete=true。保留原檔及 result.json，補送時沿用原始內容與識別碼。reported 表示已收件，state 為 partial 或 unconfirmed 時仍須查核。

## 容器與 Husky

在核准建置區製作映像。cli 固定 Python 基底摘要，供驗證、沿用及獨立上傳。generator 另需 Alpine 套件庫與 npm，請固定內部套件庫快照，建好後記錄最終映像 digest 並預載至 Runner。離線環境無法冷建 generator。只在專用 docker/cli/ 目錄放置乾淨副本與可由 UID 65534 寫入的 out 目錄。

```sh
docker build --target cli -t pointer-cli:1 .
docker build --target generator -t pointer-generator:1 .
# 在 docker/cli/ 下以 input/ 放置四棧與設定
for stack in spring vue node go; do
  config=config.$stack.json
  if [ "$stack" = spring ]; then config=config.example.yaml; fi
  docker run --rm --pull=never --network=none --read-only \
    -v "$PWD/input:/in:ro" -v "$PWD/out:/out" pointer-cli:1 \
    prepare "/in/$config" "/out/$stack"
done
```

容器補產改用 pointer-generator:1、新的 out、上述 scan 輸入，Go 加上 `-v "$PWD/modules:/modules:ro" -e GOMODCACHE=/modules`。上傳另用 cli 映像、核准的網路、可信設定和原輸出，透過執行環境注入憑證，不在 argv 放值。

### H1～H7 核對

依 Husky e80cc15 的 internal/plugins/schema.go、pluginsource/evidence.go、pluginrunner/docker.go、plan.go、proxy.go 及 plugins/delivery.go 靜態核對。plugin.yaml 僅準備附件。以工作區核准映像 ID 取代 img-pointer。實機試跑、流程授權及下列擴充仍須另驗。

| 能力 | 現行設定及限制 |
|---|---|
| H1 | 在流程設 pipeline.succeeded、onError=continue。CD 另綁 deployment.succeeded。由外掛歷史重試，勿重做部署。 |
| H2 | artifacts required，將 config.json 和其 source 子目錄放在 /husky/artifacts 根下，使用同次建置檔案。每服務獨立附件與步驟。輸出 /husky/output/ci 的三個 JSON。優先用 cli 與既有清冊，需 Go 快取時在外部先補產。 |
| H3 | Husky 有來源證據，未保證完整注入。由受信任建置步驟固定 SHA、版本、建置名稱與產物摘要。下載後以上游可信設定重驗，不能直接採信附件內設定。 |
| H4 | 容器 network=none，代理僅 POST 識別資料。由獨立授權工作下載附件再執行 upload。直接傳檔、部署 JSON、回傳 HTTP 詳情需 Husky 擴充。 |
| H5 | 代理有版本、目的地及動作別名，無 CLI 密鑰注入。獨立工作分服務與環境綁 tokenEnv、cdTokenEnv，輪替後重新取用。 |
| H6 | 外部 CD 提供 deployment.json 並執行 event 或 snapshot。成功事件不足以推定全量，未知時間不補值。 |
| H7 | 保留宣告輸出及獨立工作的回應、原設定與可信摘要。沿用原鍵或 snapshotId 補送，已受理先 poll。重新補產可能改變摘要。 |
