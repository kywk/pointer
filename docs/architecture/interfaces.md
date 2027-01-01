# 對外介面與模組契約

[English](../en/architecture/interfaces.md) | 繁體中文

本頁是第一版實作起點。URL、欄位命名及錯誤格式為工程選擇，已實作端點見 [OpenAPI](../../contracts/openapi.yaml)。T01 已在 `contracts/` 建立版本化 OpenAPI 契約，後續任務按範圍同步更新契約、前端使用端、Go 處理邏輯與合成範例。若調整這些選擇，須維持[已核定的行為](../requirements/spec.md)。

## 通用約定

- 網站及整合 API 使用 HTTPS 與 `/api/v1` 前綴。JSON 欄位使用 camelCase，時間使用含時區的 RFC 3339 字串，排程另存 IANA 時區。識別碼由伺服器指派，外部原始識別碼另存。
- 網站使用伺服器工作階段。保護 Cookie、驗證變更操作的來源與防偽請求資訊。管理操作須有有效的 MFA 證明。CD 使用限服務與環境的獨立憑證，不能存取網站工作階段或其他服務。
- 列表支援 `cursor`、`limit` 與各頁篩選，回傳 `items` 及 `nextCursor`。先套用授權才計算分頁及統計。公開情資與內部影響分開取用。
- 長工作接受後回傳 HTTP 202、`jobId` 與查詢位置。工作結果包含狀態、開始與完成時間、成功及拒絕筆數、可公開的失敗代碼。查詢工作也須核對原作用範圍。
- 重試型寫入使用 `Idempotency-Key`，按呼叫者、操作、目標及請求內容辨識。同鍵同內容回傳既有結果，同鍵不同內容回 409。部署事件及離線包還須核對其來源識別碼。
- 未登入回 401，無操作權回 403，無權得知是否存在的跨團隊資源與不存在資源均回 404，狀態或版本衝突回 409，過大回 413，格式或內容不合法回 422，限流回 429。錯誤本文含 `code`、`message`、`requestId` 與可選欄位提示，避免揭露機密。`requestId` 與回應標頭 `X-Request-Id` 相同，可在日誌查到。第二因素的等待逾時回 401 `challenge_expired`，須重新輸入帳密。
- 錯誤可另附原因代碼 `reason` 與參數 `params`，`message` 維持繁體中文。其他語言先依 `reason`、再依 `code` 取自己的句子並代入 `params`，沒有譯文時顯示原本的 `message`。總覽的健康提醒同樣附上 `code` 與 `params`。[server-codes.json](../../contracts/server-codes.json) 列出全部代碼，每個語言包都須涵蓋。
- 併發狀態變更須帶讀取時的版本並在交易中核對。過時的接手、核准或結案請求回衝突，介面提示重新載入。

## 接口清單

下列均省略共用前綴，健康探針除外。每個寫入端點同時核對角色、資源範圍與狀態。此表列出主要操作，新增查詢參數及細項時以該任務的 OpenAPI 變更為準。

| 任務 | 方法與路徑 | 使用者及結果 |
| --- | --- | --- |
| T01 | `GET /health/live`、`GET /health/ready`（根路徑） | 存活與就緒分開。只提供必要狀態，資料庫或遷移未就緒時 readiness 回 503 |
| T01 | `GET /status` | 網站確認 API 可用及發布版次，不回傳連線字串或內部拓撲 |
| T02 | `GET /sessions/options` | 以 Cookie 綁定登入表單的 CSRF，回傳企業登入及 MFA 政策 |
| T02 | `POST /sessions`、`POST /sessions/mfa`、`DELETE /sessions/current`、`GET /me` | 本機登入、完成第二因素、登出、查詢本人及可用範圍 |
| T02 | `PUT /me/password`、`PUT /me/totp` | 本人以現有要素變更密碼或驗證器，成功後所有工作階段失效 |
| T02 | `PUT /admin/accounts/{id}/credentials`、`DELETE /admin/accounts/{id}/lock` | 系統管理者重設他人的登入要素、解除登入鎖定 |
| T02 | `GET /oidc/start`、`GET /oidc/callback` | 企業登入，驗證回應並映射本機身分及管理者 MFA 要求 |
| T02 | `/teams`、`/projects`、`/services`、`/services/{id}/grants` | 依權限查詢與管理層級、主要負責團隊及協作範圍 |
| T02 | `PUT /teams/{id}`、`/projects/{id}`、`/services/{id}`，及各自的 `/state` | 改名、停用與重新啟用。須帶 `version`。仍有相依項目時回 409，`code` 說明原因 |
| T02 | `POST /projects/{id}/transfer`、`/services/{id}/transfer` | 移轉給另一個團隊 |
| T02 | `GET /organization/{kind}`、`GET /teams/options` | 可維護的項目（含停用），以及選擇團隊用的編號與名稱 |
| T02 | `/admin/accounts`、`/admin/credentials`、`/admin/audit` | 管理帳號、輪替與撤銷憑證、查閱授權範圍內稽核資訊。密鑰不回顯 |
| T02 | `GET /public/references` | 企業成員共用公開資料集連結，不含內部影響 |
| T02 | `POST /services/{id}/deployment-access` | 獨立 CD 憑證查核服務與環境，不寫入事件。同一憑證一小時內的重複拒絕合併為一筆稽核，結果記為 `denied×次數`，未知呼叫者共用一筆 |
| T03 | `/sources`、`GET /sources/{id}/runs`、`POST /sources/{id}/sync` | 所有成員可查健康與更新紀錄，系統管理者管理排程及觸發更新。新來源預設 C 級，網址建立後固定 |
| T03 | `POST /sources/{id}/trust-reviews`、`GET /trust-reviews`、`PUT /trust-reviews/{id}` | 管理者申請調整等級，只有資安管理者能核准或駁回。核准後重新比對該來源的漏洞 |
| T03 | `GET /documents`、`GET /documents/{id}` | 全文搜尋公開情資，查閱修訂、評分歷程、公告範圍及共用的原始證據 |
| T03 | `GET /jobs/{id}` | 服務工作依服務可見範圍，來源工作限管理者，全公司重評限資安管理者，其餘回 404 |
| T04 | `POST /services/{id}/sboms`、`GET /services/{id}/sboms` | 主要負責團隊上傳 CycloneDX 檔案、建置識別碼及歷史標記，查詢歷次修訂 |
| T04 | `GET /sboms/{id}`、`GET /sboms/{id}/components`、`GET /sboms/{id}/components/{component}` | 查閱來源、涵蓋程度、資料缺口、元件及最短相依路徑 |
| T04 | `PUT /builds/{id}/retirement` | 團隊負責人或資安管理者登錄或撤回停止運行的證據，留下稽核 |
| T05 | `GET /assessments`、`GET /assessments/{id}` | 查閱有效清冊的判定、理由、採用的公告修訂與評分、相依路徑及歷次判定。清單與總數只含獲授權服務 |
| T05、T07 | `POST /assessments/{id}/reviews`、`POST /assessments/reviews` | 資安管理者記錄覆核結論與依據，回傳重算工作。批次最多 100 筆，全部成立或全部不成立 |
| T06 | `POST /services/{id}/deployments/events`、`POST /services/{id}/deployments/snapshots` | CD 回報單次異動或指定環境完整版本集合 |
| T06 | `POST /services/{id}/deployments/manual`、`GET /services/{id}/deployments`、`GET /services/{id}/deployments/reports` | 手動附證據登錄，查看有效版本、數量、衝突與回報歷程 |
| T07 | `GET /alerts`、`GET /alerts/{id}`、`GET /alerts/{id}/activities`、`GET /alerts/{id}/assignees`、`POST /alerts/{id}/actions` | 查詢、接手、指派、備註、處理、提交修復、驗證及排除，保留活動歷程 |
| T07 | `POST /alerts/{id}/risk-requests`、`POST /risk-requests/{id}/decisions` | 提交適用範圍、理由與期限，另一名具權限者核准或拒絕 |
| T08 | `GET /notifications`、`/notifications/{id}`、`/notifications/status`，`PUT /notifications/{id}/read`、`/notifications/read` | 個人通知、內容、未讀數與閱讀狀態，均不代替正式接手 |
| T08 | `POST /notifications/popups` | 領取待顯示的瀏覽器彈窗，每則只交付一次，只含公開資訊 |
| T08 | `/notification-policies/{scope}/{id}` | 團隊、服務、資安、管理階層及系統管理者的收件設定。服務可覆寫或恢復沿用團隊 |
| T08 | `/notification-settings`、`POST /notification-settings/tests` | 系統管理者設定郵件、Slack、摘要排程與提醒，並寄送測試訊息 |
| T08 | `GET /deliveries`、`/deliveries/{id}`、`POST /deliveries/{id}/retry` | 系統管理者查閱站外派送與每次嘗試，補送單一管道 |
| T09 | `GET /overview` | 依角色排列的首頁。告警、清冊與進度只含獲授權服務 |
| T09 | `GET /articles`、`GET /vulnerabilities`、`GET /vulnerabilities/{key}` | 新聞、漏洞與 KEV 清單，以 CVE 編號或別名開啟詳情。所有成員看到相同內容 |
| T09 | `/watchlists`、`/watchlists/{id}` | 個人與團隊關注清單。以 `watchlist` 參數篩選上列兩份清單 |
| T10 | `GET /vulnerabilities/{key}/impact` | 漏洞命中的獲授權服務，含告警、運行版本、受影響元件與引入路徑 |
| T10 | `GET /components`、`GET /components/{id}`、`GET /components/{id}/occurrences` | 跨服務彙整的元件、版本、漏洞與使用位置 |
| T10 | `GET /sboms/{id}/dependencies` | 逐層讀取相依樹，可只列通往漏洞的分支 |
| T10 | `GET /services/{id}/comparison`、`/comparison/components`、`/comparison/vulnerabilities` | 比較同一服務的任意兩份清冊 |
| T10 | `GET /services/{id}/trend`、`GET /projects/{id}` | 各建置的漏洞數、八週告警變化，以及專案的風險摘要 |
| T11 | `/admin/ai`、`POST /admin/ai/tests` | 系統管理者選擇供應端、查看處理狀況，並以虛構報導測試 |
| T11 | `GET /articles/{id}/digest`、`GET /vulnerabilities/{key}/digest` | 報導與漏洞的繁中摘要、生成來源、引用，以及依公告整理的修補版本 |
| T11 | `GET /digests`、`GET /digests/{id}` | 每日公開情資彙整 |
| T12 | `/intelligence/imports`、`GET /intelligence/imports/{id}` | 系統管理者匯入帶清單及簽章的離線情資包。所有成員可查詢結果、拒收原因及資料涵蓋時間 |
| T12 | `/intelligence/signers` | 資安管理者登錄或撤銷受信任的簽署者 |
| T13 | `/admin/retention`、`POST /admin/retention/runs` | 兩種管理者查閱保存天數與清理結果，系統管理者調整或立即清理 |
| T13 | `/retention-holds`、`DELETE /retention-holds/{id}` | 資安管理者新增或解除服務、建置的稽核保留 |
| T13 | `GET /recovery`、`GET /recovery/backups` | 系統管理者查閱備份狀態與最近一次還原 |
| T13 | `GET /recovery/deliveries`、`POST /recovery/deliveries/{id}/decisions` | 管理者核對還原後待確認的舊通知，附理由與證據決定略過或補送 |

## 高風險的資料交換邊界

### 清冊匯入

網站以 multipart 表單提交 `file`、`buildId`、`version`、`historical` 及選用的 `imageDigest`。驗證使用者有權管理該服務，檔案必須是支援的 CycloneDX JSON。工作結果回傳清冊識別碼、五類元件涵蓋程度與資料缺口。歷史標記不構成已下線的證據。

- **先檢查再接受**　格式、版本、必要欄位、識別碼重複及相依引用有誤時回 422，超過 `SBOM_MAX_BYTES`（預設 20 MiB）、50,000 個元件或 500,000 條相依時回 413。拒收的檔案不留紀錄，原有清冊繼續有效。
- **建置與修訂**　同一建置識別碼固定對應一個版本及映像摘要，不同時回 409。相同內容回傳既有清冊。內容不同時新增修訂，全部元件寫入後才切換為有效清冊。較早送出卻較晚完成的修訂只留歷史。
- **目前有效的清冊**　`GET /services/{id}/sboms?current=true` 只列出各建置的有效清冊。
- **來源套件**　rpm、deb、apk 依序採用套件座標的 `upstream`、Trivy 與 Syft 的來源套件屬性，並納入 epoch。取不到時列為缺口 `missing_source_package`，仍以現有名稱比對。
- **涵蓋程度**　`listed` 表示已列出，`partial` 附上缺口與數量，`unknown` 表示清冊沒有提供。依 CycloneDX 規則，未出現在 `dependencies` 的元件視為相依未知。

### 比對與判定

比對工作鎖定漏洞後讀取當時的公告、清冊與覆核，再寫入判定。較早排入的工作也以目前資料計算，因此兩種到達順序的結果相同，舊工作無法覆寫新判定。

- **重跑**　分批比對只要有進度就重新計算失敗次數。用盡次數後，在 5、10、20、40 分鐘後重排，之後每小時一次。每分鐘另行核對，補上沒有比對工作的清冊。
- **不完整的公告**　CVE 的 CNA 與 ADP 都會採用。版本狀態未知或無法解讀時，其餘版本不視為不受影響。OSV 的事件依版本排序後才配對。解析規則改變時，`source.reparse` 工作重讀已保存的原文，不新增修訂，也不影響新聞時間。
- **採用的證據**　只看 A、B 級來源目前有效且未撤回的修訂。先用套件座標對應。清冊元件沒有可查的套件座標時才用 CPE。只有名稱相符，或公告只以 CPE 描述套件生態系的元件時，最多列為疑似命中。CPE 只比較數字版本，帶字母的版本無法比較，也列為疑似命中。
- **同一份原始證據**　引用同一份原始公告的文件視為一組，只計一次，其他文件列為轉述。GHSA 編號相同也視為同一份公告。組內不一致時採最保守的結果，依序為受影響、未知、有條件、不受影響。結果相同時依原始公告、指定發行版、來源等級與文件編號決定代表。沒有共同公告的來源互相矛盾時，仍為 `source_conflict`。
- **判定理由**　`version_in_range` 為確認命中。`version_fixed`、`version_excluded` 為確認不受影響。`source_conflict`、`platform_condition`、`identity_uncertain`、`missing_version`、`missing_release`、`incomparable_version` 為疑似命中。`missing_identity`、`not_listed`、`no_dependency_graph` 為無法判定。`reviewed` 依資安覆核結論。
- **評分與通報時機**　取適用公告的最高基礎分數，只有 CVSS 2 時才採用 CVSS 2。明確排除此版本，或只列其他套件的公告不提供分數。`urgency` 僅在確認命中時為 `immediate`、`daily` 或 `watch`。
- **覆核範圍**　結論套用到同一服務使用相同元件版本的所有建置。新評分不影響結論，公告的適用範圍改變時需重新覆核。漏洞編號合併後，先前的覆核繼續適用，並保留原編號供追溯。同一範圍有多筆時以最新者為準。
- **紀錄**　判定不覆寫。結果或採用的公告修訂改變時新增一筆，舊紀錄標示停用時間與原因。內容相同時不新增。

### 部署回報

事件以 `eventId`、`environment`、`observedAt`、`action`、`buildId`、`imageDigest` 表示。動作包含部署、回滾、移除。快照須包含 `snapshotId`、`environment`、`observedAt`、`complete` 與 `members`。每個成員都有建置識別碼、映像摘要及非負整數數量。服務識別由路徑決定，來源身分由憑證決定。

下例是合成快照。若 b14 受影響，伺服器應保存兩個版本並維持該案，不能因 b15 佔多數而結案。

```json
{
  "snapshotId": "rollout-08",
  "environment": "production",
  "observedAt": "2026-12-23T02:00:00Z",
  "complete": true,
  "members": [
    {"buildId":"b14","imageDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","count":2},
    {"buildId":"b15","imageDigest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","count":8}
  ]
}
```

不完整資料、重複成員、無法關聯清冊或互相矛盾的證據不能用來解除正式告警。手動登錄須附可追溯的證據、環境及觀測時間，操作者由工作階段決定。

每次收到回報，伺服器在同一筆交易核對權限、保存原始回報，再依觀測時間重新推導該環境的現況。收到的順序不影響結果。

- **現況的起點**　以觀測時間最新的完整快照為準。更早的回報只留歷程。沒有完整快照時狀態為 `partial`，列出所有曾回報的版本。
- **快照之後的變動**　部署與回滾會加入版本，不移除其他版本。移除事件或部分清單中的數量 0 標為 `removal_reported`，仍視為未退出，等下一份完整快照確認。事件沒有數量，沿用快照的數量或顯示未回報。
- **互相矛盾**　狀態為 `unconfirmed`，相關版本全部保留。`same_time` 是同一時間的內容不同，數量不同時不採用任何一方。`manual_cd` 是手動完整清單漏列 CD 回報仍在運行的版本。`image_mismatch` 是同一建置識別碼出現不同映像。收到較新的 CD 完整快照後以新快照為準。
- **清冊缺口**　`no_inventory` 沒有可用清冊，`risks` 為 null。`digest_mismatch` 是運行的映像與清冊登錄的不同。`digest_unverified` 是任一方缺少映像摘要，只依建置識別碼對應。
- **推導成本**　`deployment_fact` 記錄每個建置仍會影響現況的時間點，因此單次回報不需讀取全部歷程。推導規則不變。
- **撤回停止運行證據**　現況顯示建置在運行時，自動撤回該建置的停止運行證據並記入稽核，因此不再免發預警。仍在運行的建置無法登錄停止運行，回 409 `still_deployed`。
- **重送與拒收**　相同識別碼與內容回傳既有結果，內容不同回 409 `report_conflict`。成員重複，或觀測時間比伺服器時間晚五分鐘以上，回 422。
- **正式環境**　名稱列在 `PRODUCTION_ENVIRONMENTS`（預設 `production,prod`，不分大小寫）的環境視為正式環境。

### 告警與處理

判定、部署狀態或停止運行證據改變時，伺服器在同一筆交易重新核對相關服務的告警，並保存告警異動、活動歷程及待送通知。核對只看目前資料，重複或較早的輸入不會新增告警或通知。

- **開案**　確認命中且 `urgency` 為 `immediate` 或 `daily` 才開案。運行於正式環境時，按服務、環境與漏洞只有一筆進行中告警（`production`）。尚未進入正式環境的建置按建置與漏洞預警（`build`）。疑似命中不開案。歷史版本具備停止運行證據時不預警。
- **進入正式環境**　原預警轉為 `promoted` 並指向新的正式環境告警，由新案重新通報及計時。
- **受影響範圍**　每個版本標為 `affected`、`exited` 或 `excluded`。同案新增版本只更新範圍。已提交修復後再發現受影響版本，退回處理中。`standing` 為 `disputed` 時表示證據轉為爭議，告警保留。評分降至 7.0 以下時，既有告警仍需處理到結案。
- **可執行的操作**　`GET /alerts/{id}` 的 `actions` 依角色、狀態與證據列出。寫入須帶目前的 `version`，不符回 409，避免依過時畫面決定。
- **修復結案**　`verify` 需先提交修復，且 `blockers` 為空。原因代碼為 `still_affected`、`no_snapshot`、`deployment_conflict`、`no_inventory`、`digest_mismatch`、`suspected`、`not_compared` 與 `not_listed`。最後一項表示運行版本的清冊未列出該類元件，不能視為已排除。建置預警以停止運行證據結案。結案保留當時的版本與數量。
- **不受影響結案**　`exclude` 需要所有版本都有明確排除的判定。與修復結案分開記錄。
- **回滾**　結案後再次命中時另開新案，以 `predecessor` 指向前案，前案的結案時間與證據不變。
- **接受風險**　處理中或重新審查時，由主要團隊負責人申請。尚未指定團隊的服務由資安管理者申請。範圍須等於目前所有受影響版本，期限最長一年。另一名資安管理者核准，自行核准回 403 `own_request`。
- **重新審查與到期**　核准期間首次列入 KEV、升至 9.0 以上，或出現核准範圍以外的版本時，轉為重新審查。到期仍命中則重新開啟，已無受影響版本則轉為待驗證。
- **再次通報**　`notice` 記錄開案、風險升級、範圍改變與到期四種事件，由[通報](#通報摘要與派送)派送。未接手的時間從 `waitingSince` 起算，重新開啟後重新計時。

### 通報、摘要與派送

- **彙整**　同一漏洞的立即通報按收件範圍合併，另送一則給資安團隊。最後一筆命中後靜候 2 秒，最長 10 秒，讓同一批比對併入同一則通知。
- **收件範圍**　服務有自己的設定時採用該設定，否則沿用主要負責團隊。尚未指定團隊的服務由資安團隊收件。派送前重新核對，已移出名單、告警已結案或管道停用時略過。
- **站外內容**　只有漏洞編號、嚴重程度、是否已遭利用、評分及登入連結。摘要與系統通知只提示登入查閱。
- **開啟通知**　收件人，或可查看其中任一告警的人可以開啟，其他人回 404。告警與摘要數字依開啟者目前的權限計算。
- **未接手提醒**　自告警開始等待或成為重大起算，取較晚者。預設 4 小時提醒團隊負責人，24 小時提醒資安管理者，48 小時提醒管理階層群組。群組未設定時改送資安團隊。只有接手才停止提醒，已讀不影響。
- **摘要**　依設定的時區與時間產生。每日列出新的高風險命中、待處理告警與最新重大情資。每週另列近八週趨勢及 14 天內到期的接受風險。沒有待處理告警也沒有重大情資時不發送。服務中斷後補發一則，涵蓋整段期間。
- **最新重大情資**　A、B 級來源在該期間首次將漏洞列為已遭利用或 9.0 分以上時列入，不以公告發布日為準。新來源首次匯入只列期間內發布的公告。
- **派送狀態**　`pending`、`sending`、`sent`、`failed`、`unknown` 與 `skipped`。`sent` 表示對方伺服器已受理，不代表已讀。確定失敗時按 1、5、15、30、60 分鐘重試，耗盡後為 `failed`。
- **結果未知**　訊息已交出但沒有收到回覆，或派送程序中斷時為 `unknown`，不自動重送。郵件的每次嘗試使用相同 Message-ID，方便收件端辨識重複。
- **人工補送**　限 `failed`、`unknown` 與 `skipped`，只重送該管道，並重新開始一輪重試。
- **系統通知**　管道失敗或結果未知時，每個管道每小時最多通知系統管理者一次，只在站內顯示。來源逾期時，每次中斷通知一次。比對失敗以 `matching` 通知，直到全部恢復前只通知一次，站內與已設定的管道都會送出。
- **瀏覽器彈窗**　使用者自行授權，且 Pointer 頁面開啟時才會顯示。網站每 20 秒查詢一次。未授權時不領取，通知仍留在通知中心。

### 情報閱讀、關注清單與首頁

公開情資與內部影響分開取用。漏洞詳情不含公司資料，網站另以 `GET /alerts` 和 `GET /assessments` 取得讀者有權查看的影響。

- **漏洞摘要**　每個漏洞保存標題、最高評分、是否遭利用及是否已確認，情資寫入或來源調整等級時在同一交易更新。評分只採計 A、B 級來源。
- **排序**　清單依 `notedAt` 由新到舊。首次公布、確認、嚴重度升級、列入 KEV 或新增受影響產品時更新，文字修訂不會改變順序。來源首次匯入的歷史資料採用其原始日期。
- **搜尋**　完整 CVE 編號直接比對編號與別名。CVE、GHSA 等常見編號不分大小寫，其他混用大小寫的別名須照原文輸入。其他文字比對公告內容，以及受影響套件的名稱或座標。
- **嚴重度**　篩選值代表該等級以上，級距為 0.1、4.0、7.0 與 9.0。
- **待確認情資**　C 級來源的報導，提及的 CVE 都沒有 A、B 級來源佐證時列入。未提及 CVE 時，標題須提到正在發生的攻擊。正式公告到達後自動解除。
- **情資預警**　待確認報導的標題提到正在發生的攻擊時，以 `warning` 通知資安團隊，每小時最多一則。只處理三天內的報導，不建立判定或告警。
- **關注清單**　條件可為 `product`、`package`、`vendor`、`keyword`、`category`、`vulnerability`，符合任一項即列入。最低嚴重度另行限制，已遭利用者一律保留。團隊清單由團隊負責人維護，所有成員可讀，其他人回 404。
- **關注通知**　每 5 分鐘檢查一次，以 `watch` 通知，只在站內顯示。送出後一小時內的新情資合併為下一則。已通知的漏洞僅在升至更高等級或列入 KEV 時再次通知。
- **首頁**　資安管理者看到全公司的重大與已遭利用告警、各團隊未修復統計、即將到期的接受風險及來源狀態。其他成員看到所屬服務的待辦、相關情資、待升級元件、修復進度與清冊完整度。
- **比對狀態**　服務、專案與首頁的 `comparison` 為 `missing`（沒有清冊）、`pending`（比對中）、`failed`（比對失敗）或 `done`。`assessed` 只在 `done` 時為 true。公告比對失敗時無法確定涉及哪些服務，因此所有已有清冊的服務都標為 `failed`。
- **待升級元件**　由未結案告警彙整。`target` 是可修補全部已知修補漏洞的最早版本，`unfixed` 是尚無修補版本的漏洞數。

### 服務影響、清冊比較與元件

所有查詢先限定讀者可查看的服務，再計算數量與排序。協作團隊看得到獲授權服務所屬的專案名稱，但專案內的服務數與告警數只計入獲授權者。

- **漏洞影響**　列出目前命中或曾經開案的服務，正式環境有未結告警者在前。已結案的服務繼續列出，方便查閱修復證據。運行版本的 `verdict` 為 `none` 時表示清冊已比對且未命中，`unknown` 表示沒有可用的比對結果，不能視為安全。
- **引入路徑**　`path` 是從應用程式起的一條最短路徑，`parents` 是直接上層的數量。清冊沒有相依關係時 `path` 為 null，畫面顯示「相依資料不足」。
- **清冊比較**　`from` 與 `to` 可為同一服務的任意兩份清冊，不必相鄰，也不限新舊順序。元件以套件識別對應，因此升級列為 `changed`，不會列成移除與新增。
- **漏洞差異**　`fixed` 表示基準命中、對象已比對且未命中。對象未列出該類元件或尚未比對時，列為 `unclear`，反向比較時同理。
- **修復與部署分開**　`fixed` 只說明清冊。`running` 列出正式環境目前仍受影響的建置，`unproven` 列出清冊不足以判定的建置。兩者皆空且環境為 `confirmed` 時，才能說明最新完整快照沒有受影響版本。告警仍須由人驗證結案。
- **已被取代的清冊**　`judged` 為 `frozen`，表示判定停在被取代的當時，不再隨情資更新。
- **趨勢**　最近 12 個建置一律以現有情資判定，可直接比較。新公布的漏洞因此也會計入舊建置。
- **元件**　涵蓋所有建置的有效清冊，包含已不再部署的建置。`production` 另外標示正式環境運行中的服務數。
- **排序與分頁**　上列清單、`/projects` 與 `/services` 依名稱或風險排序，`nextCursor` 是位置而非編號。翻頁期間資料異動時，項目可能重複或略過。

### AI 助理

- **送出的內容**　任務種類、CVE 編號或日期，以及每份公開文件的編號、類別、是否審核過、發布日、標題、內文、相關 CVE、評分與公告所列修補版本。不送來源名稱，因為由管理者命名。請求不附工具，也不含 Pointer 的位址。
- **挑選對象**　每日公開情資、近 7 天的報導、近 7 天受注目的重大或已遭利用漏洞，以及被報導提到的漏洞。單篇提到超過 5 個漏洞時，不逐一整理。挑選只看公開資料，也不提供讀者指定對象的功能，避免送出的題目透露公司關心的產品。
- **篇數與重試**　同時最多 4 篇等待。同一漏洞至少間隔 6 小時，內文沒有改變時不重送。每篇失敗後 6 小時再試，最多三次。變更設定後重新計算。
- **接受回覆的條件**　只讀取固定欄位。標題與摘要須含中文並引用已送出的文件。摘要出現引用文件沒有的版本號、CVE 或網址時整篇退回，建議出現時略過該項。核對以完整的版本號或編號為單位，只比對該段引用的文件。未知的分類改為 `null`，畫面顯示「未知」。
- **修補版本**　`fixes` 由審核過的公告依規則整理，不採用 AI 的說法。空陣列表示未知。
- **狀態**　`failed` 或 `waiting` 時仍可能附上先前的 `digest`。`outdated` 表示整理後來源已有更新。
- **OpenAI 相容 API**　呼叫 `{endpoint}/chat/completions`。供應端不支援 `response_format` 時改以一般請求重送。
- **Corgi**　以 Workspace API Key 查詢專案的發布目標，再以 A2A 1.0 HTTP+JSON 送出單一 `data` 區塊 `{"text": "…"}`，之後查詢任務至終態。代理須在成果回傳指示所述的 JSON 物件，或以 `{"text": "…"}` 包裝。重試沿用同一個 `messageId`，已有任務編號時只查詢。目前沒有驗證 Agent Card 簽章與執行回條，信任範圍是設定的 HTTPS 閘道。
- **與內網判定分開**　AI 使用獨立的處理通道與資料表。比對、告警及通知不讀取 AI 產出。

### 離線情資包

`pointer-cli` 與伺服器共用同一套抓取與解析程式。資料包存放各來源的原始文件，由內網解析，因此直連、代理與離線三種模式得到相同的修訂與判定。操作步驟見[部署說明](../../deploy/README.zh-TW.md#在斷網環境更新情資)，簽署方式見 [ADR 0010](../adr/0010-bundle-signing-and-key-custody.md)。

- **檔案**　單一 ZIP。`manifest.json` 是清單，`manifest.sig` 是清單原始位元組的 Ed25519 簽章，其餘每個來源一份 `NN-<種類>.jsonl`。清單的 `format` 目前為 `pointer-bundle/1`，內網遇到較新的格式會拒收。
- **版本**　每個狀態目錄是一個系列，每次成功打包加一。增量包只含基準版本之後變動的文件，目前版本不低於基準且低於包版本時才接受。換用另一個系列時須匯入完整包，且各來源的涵蓋日期不可倒退。
- **匯入**　請求本文就是檔案，檔名放在 `name` 參數，上限由 `BUNDLE_MAX_BYTES` 設定。背景工作驗證全部內容後，在一筆交易內更新所有來源，期間讀者與比對只看得到舊資料。
- **重複匯入**　相同的包回報 `repeated`，不更新資料，也不發通知。識別碼相同但內容不同時拒收。
- **來源**　以種類與網址對應既有來源，沿用其信任等級。不認得的來源自動建立為 C 級且停用。來源正在連網更新時拒收，避免兩種更新方式互相覆蓋。
- **來源缺口**　`gap` 是變更紀錄已不含的期間。匯入涵蓋起點的資料包後解除。資料包本身的起點晚於本機涵蓋日期時，目前不會偵測中間的缺口。
- **日期**　`importedAt` 是匯入時間，`coveredTo` 是資料涵蓋日期，`collectedAt` 是連網主機完整讀取的時間。最後一項超過七天時，來源標為更新逾期。

| `errorCode` | 原因 |
| --- | --- |
| `untrusted_signer`、`invalid_signature` | 簽署者未登錄或已撤銷，或簽章不符 |
| `bundle_format`、`bundle_unsupported`、`bundle_damaged` | 不是資料包、格式較新，或內容與清單不符 |
| `missing_base`、`bundle_outdated`、`source_outdated` | 缺少前置版本、版本倒退，或來源的涵蓋日期倒退 |
| `bundle_conflict`、`source_online`、`source_name_taken` | 識別碼重複但內容不同、來源正在連網更新，或名稱已被其他來源使用 |

`detail` 附上目前版本 `present`、所需的 `base` 或相關來源，網頁據此說明補正方法。

### 還原後的派送核對

`pointer recover [--stopped-at <時間>]` 先確認主金鑰能解開所有密文，再核對待送通知，最後輸出 JSON 結果。資料庫識別由叢集識別碼與資料庫編號組成，與紀錄不同即視為還原的副本。Worker 啟動時也會檢查，未執行指令時同樣會隔離待送通知。

- **判定順序**　已失效的列為 `skipped`。原定時間晚於 `--stopped-at` 的回到 `pending`。其他列為 `held`，等候人工決定。
- **還原後才產生的通知**　事件發生在還原之前，且無法證明原系統尚未送出時，同樣列為 `held`。站內通知照常建立。
- **人工決定**　請求須帶 `version`、`reason` 與 `evidence`。選擇補送後，派送前仍會重查告警與收件設定。
