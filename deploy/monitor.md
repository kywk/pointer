# 獨立部署監測

[English](../docs/en/deploy/monitor.md) | 繁體中文

每個環境和服務使用獨立的設定、收件目錄與本機持久狀態目錄。各端對時，以受限身分和已驗證的管道發布 JSON，原子替換收件檔。監測端唯讀存取收件檔，僅需寫入自己的狀態目錄。可直接複製 [設定範例](monitor.example.json)。

```sh
python3 -B deploy/monitor.py config.json sample.json state.json
```

每分鐘跑一輪。`sample.json` 繼續使用受限 DBA 收集器的彙總並加上 `scope`。`firstSeconds` 為 `null` 時列為未知。若原先在同一份 JSON 提供磁碟及保存證據，升級時改接下表的三份來源檔。每份檔案都要附上相同的 `scope` 和本次實際採樣時間 `at`（UTC，距今未滿 60 秒）。

| 來源 | 唯讀採樣設定 |
| --- | --- |
| `diskSample` | 在受監測主機執行 `python3 -B deploy/monitor_samples.py sit/pointer / /srv/postgres`，以實際檔案系統掛載點取代範例。收集器輸出各掛載點中最低的 `freePercent`。任一掛載點不可用或讀取失敗時輸出 `null`。 |
| TLS | 監測機從 `origin` 直接握手取得站台憑證的剩餘天數，並獨立檢查 HTTPS 就緒與版號。使用私有 CA 時在設定加上 `ca` 憑證路徑。握手或信任驗證失敗時 TLS 為未知。 |
| `vaultCopySample` | 由異機保存端提供 `object`、`completedAt`、`verifiedAt`、`readable`。`object` 唯一識別儲存位置、副本及版本。`completedAt` 是該版本首次完成的時間，後續讀回不更新它。`verifiedAt` 是該版本讀回核對摘要成功的時間，當輪確認可讀才填 `readable: true`。 |
| `vaultLockSample` | 從儲存端的唯讀物件保留資訊取相同版本的 `object` 和 `retainUntil`。確認儲存端對該版本強制保存鎖才填 `locked: true`。鎖需涵蓋副本完成起至少 `vaultRetentionDays`（預設 30 天），且仍在生效。 |

每份樣本內的時間用 `YYYY-MM-DDTHH:MM:SSZ`。檔案遺失、過期、範圍不符、物件版本不同或證據不全時，對應訊號為未知。預設磁碟低於 20% 預警、低於 10% 升級，TLS 剩 30 天預警、7 天升級，異機副本完成後滿 18 小時預警、24 小時升級。

## 失聯與備援

`primary`、`fallback` 是受管執行檔的絕對路徑。它們從標準輸入讀事件 JSON，以 `id` 去重，確認送達後退出 0。主要通道失敗時切換備援，重大事件直接走備援。仍未確認的事件保留原 `id` 待下輪重試。

`heartbeat` 同樣是受管執行檔的絕對路徑。成功儲存狀態並處理完待送事件後，監測器才把心跳 JSON 送到該程式的標準輸入。每個 `scope` 和 `minute` 有固定的 `id`，`minute` 以 Unix 時間的整數分鐘表示。接收端留存最新心跳，原樣原子更新 `heartbeat.json`，確認接收後退出 0。心跳代表這輪監測完成，個別探針仍可為未知。

在獨立值班主機上，每分鐘於監測排程之後檢查心跳。`watchdog.json` 只需要相同的 `scope` 與可獨立送達的 `fallback`。兩輪收不到新心跳就送出 `monitor` 未知事件，連續兩輪收到新心跳才發恢復，兩者都走備援。

```sh
python3 -B deploy/monitor.py --watchdog watchdog.json heartbeat.json watchdog-state.json
```

隔離演練可停止主監測兩輪，再恢復兩輪，核對備援各收到一次失聯與恢復。另中斷主要通道，核對備援接收同一筆事件。正式保存端的強制鎖和獨立值班平台須在實際環境取證。


## 限制資料庫採樣權限

DBA 在 V32 遷移後建立獨立登入角色，只給指定資料庫的連線與 public schema 的 USAGE。以資料表擁有者身分在 psql 指定既有角色名（`-v collector=pointer_collector`），授予 [sample.sql](sample.sql) 使用的 27 個欄位。確認該角色沒有其他群組繼承權限。僅在受管收集器使用此角色，監測機只收彙總。

```sql
BEGIN;
GRANT SELECT (version, stopped_at, last_run) ON worker_heartbeat TO :"collector";
GRANT SELECT (enabled, last_success, active_since, interval_minutes) ON source TO :"collector";
GRANT SELECT (alert_id, urgency, created_at, handled_at) ON notice TO :"collector";
GRANT SELECT (id, closed_at) ON alert TO :"collector";
GRANT SELECT (alert_id, notification_id) ON notification_alert TO :"collector";
GRANT SELECT (id, kind, urgency) ON notification TO :"collector";
GRANT SELECT (id, notification_id, state, created_at, tries) ON delivery TO :"collector";
GRANT SELECT (delivery_id, number, result, dispatched_at) ON delivery_attempt TO :"collector";
COMMIT;
```
