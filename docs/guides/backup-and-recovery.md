# 備份、升級與災難復原指南

[English](backup-and-recovery.en.md) | **繁體中文**

本指南整理 Pointer 的資料庫備份策略、版本升級檢查（`V14→V15→V22→V28→V31`）與災難還原對帳流程。

---

## 1. 備份策略與主金鑰保管

- **自動排程**：`backup` 容器每日於 `BACKUP_AT`（預設 `02:30,14:30`，依系統通知時區）輸出 `.dump` 與 SHA-256 校驗檔至 `BACKUP_DIR`，由保存端依 `BACKUP_KEEP_DAYS` 政策（預設 30 天）另設生命週期，寫入端不清除歷史檔案。超過 26 小時無成功備份會自動發出系統告警。
- **手動立即備份**（每次升級或高風險維護前必做）：
  ```bash
  pointer_compose exec -T backup /bin/sh /backup.sh now
  ```
- **分離保管原則**：
  - `BACKUP_DIR` 須位於異機儲存空間並限制存取（內含清冊、告警與加密後憑證）。
  - `MASTER_KEY` **不包含於資料庫備份內**，須存放於獨立密鑰管理工具並由不同人員保管。遺失 `MASTER_KEY` 將導致既有整合密鑰與本機 TOTP 無法解密（需重新登錄整合憑證並執行 `reset-account` 救援）。

---

## 2. Schema 升級注意事項（V14 → V31）

Flyway 遷移位於 [db/migrations/](../../db/migrations/)，**永久保留跳號 `V19`**，且與 `services/server/internal/platform/http.go` 的 `schema` 常數對齊。每次升級前皆須：封鎖外部寫入 → 停止 `web`/`api`/`worker` → 執行手動備份並確認校驗檔 → 再執行新版遷移。

| 升級區間 | 關鍵變更與注意事項 |
| --- | --- |
| **V14 → V15** | 鎖定 `assessment` 表回填元件名稱、軟體識別碼並建立風險索引（51 萬筆約 10 秒、空間增約 2 倍）；正式環境須先以副本估計維護窗與 WAL 空間 |
| **V15 → V22** | 啟用三帳分權（`APP_PGUSER`／`BACKUP_PGUSER`）；升級後背景自動重讀 CVE／OSV 公告並重算有效清冊；OS 套件（rpm/deb/apk）之來源套件與 epoch 僅於匯入時解析，須**重新匯入既有清冊**；`V22` 回填部署歷程期間會短暫擋住 CD 回報 |
| **V22 → V28** | 新增第二版資料表與效能索引：`V23`（CI 推送權杖與原始碼座標）、`V24`（受影響功能面與 `ai.surface`）、`V25`（`reachability_setting`、`agent` 憑證類型、程式碼使用判定與分析佇列）、`V26`（總覽聚合索引）、`V27`（漏洞合併、SBOM 匯入工作與清冊比對索引）、`V28`（團隊元件清單索引，建立期間會擋住清冊匯入）。升級後受控分析代理預設維持 `off`，不影響第一階段通報 |
| **V28 → V31** | V29 回填映像產物，V30 加入服務環境分類覆寫，V31 新增修復歷程。維持自動回填關閉，依 [HP12](husky-acceptance.md#hp12) 驗證舊請求、人工流程和還原。 |

**失敗回復原則**：禁止直接降版 schema 或刪除原資料目錄。若遷移中途失敗或新舊 schema 不相容，應保留原庫供查核，並依第 3 節以舊版備份還原至全新空庫。

---

## 3. 從備份還原與通知對帳

沿用原部署的 `pointer_compose` 與環境變數，還原至全新空的 `PGDATA_DIR`（外部庫則先建立空資料庫）：

```bash
# 1. 停止原服務並記下中斷時間，建立全新資料目錄
pointer_compose down
export PGDATA_DIR=/srv/pointer/db-restored
mkdir -m 700 "$PGDATA_DIR"

# 2. 啟動空庫並還原（自動驗證 SHA-256；非空庫會拒絕執行）
pointer_compose up -d --wait db
pointer_compose run --rm --no-deps restore pointer-YYYYMMDDTHHMMSSZ.dump

# 3. 執行遷移與角色授權（外部庫加 --no-deps）
pointer_compose run --rm migrate

# 4. 注入原 MASTER_KEY 並對帳待送通知（無法確認中斷時間時省略 --stopped-at）
pointer_compose run --rm --no-deps api recover --stopped-at 2026-12-29T01:00:00+08:00

# 5. 啟動服務
pointer_compose up -d
```

### 還原後必檢清單

1. **重新登入**：還原後所有既有工作階段一律失效，須重新登入。
2. **待確認通知對帳**：系統管理者開啟 **系統管理 → 備份與復原（`/recovery`）**，逐筆決定「中斷前排定、送達狀態不明」的通知要補送或略過（並記錄理由）；中斷後才排定的會自動補送，已結案或收件人變更者自動略過。
3. **驗證與補送資料**：於 **通知設定** 寄送測試信／Slack，確認情資來源恢復更新，並請團隊或 CI/CD 補送備份時間點之後的清冊與部署快照。
4. **切勿直接複製磁碟快照**：直接複製 PGDATA 或掛載磁碟快照無法觸發還原偵測，可能導致舊通知重複發送。

保存主機以獨立身分執行 `python3 -B deploy/archive.py "$DUMP" "$VAULT" "$DIGEST"`，摘要取自受保護的成功紀錄。兩路徑都用絕對路徑。只允許建立、讀回，拒絕覆寫、刪除和縮短保留鎖。於儲存端實測拒絕，不能以程式的同名拒絕代替。失敗殘件隔離，重新傳送到新目錄。異機讀回、保留鎖、主金鑰版本及還原演練均核對後才算可復原。另由未撰寫本手冊的人執行還原，記錄資料點、中斷、恢復 UTC，逐筆比對待送、已送、未知及舊登入。逐段記錄遷移前後 pg_current_wal_lsn() 差、鎖等待、磁碟最低餘量、停寫與重算耗時。遷移未變且證明相容時另取 rollback 核准，否則保留原庫並還原空庫。
