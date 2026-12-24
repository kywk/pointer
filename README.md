# Pointer 資安前線情報站

Pointer 要幫公司回答兩個問題。最近有哪些值得關注的漏洞？其中哪些可能影響公司使用的軟體，需要主動通知相關人員？

**M1 至 M5 已通過開發驗收，尚未正式發布。** 目前可閱讀公開情資、匯入軟體清冊、比對風險、記錄部署、處理告警、發送通知，並由 AI 產生附來源的繁體中文摘要。斷網環境可匯入離線情資包，資料可從每日備份還原。請依[部署與首次登入](deploy/README.md)啟動。接續工作請讀[交接文件](docs/handoff.md)。第一版獨立提供公開情資，並用範例 SBOM 驗收從檔案匯入、版本比對到測試通報的完整流程。公司稍後再接入 Sonatype。

以下為第一版規劃。尚未匯入清冊時，使用者可閱讀資安新聞、查詢漏洞及訂閱關注清單。匯入清冊後，可從 CVE 追查有權查看的服務、相依路徑與部署版本，直到修復完成。

## 從情資到通報

1. **定期蒐集情資**。追蹤 CVE、已知遭利用漏洞、開源套件公告、原廠公告及資安新聞。重大消息尚待查證時，可先提醒資安團隊。
2. **對照公司軟體清冊**。匯入 CycloneDX JSON 1.6 或 1.7 格式的軟體物料清單（SBOM），在內網比對容器基底映像、作業系統套件、執行環境及直接與間接相依套件。
3. **主動通報並追蹤修復**。依部署證據區分建置版本預警與正式環境告警。第一版支援站內通知中心、瀏覽器彈窗、電子郵件和 Slack。第二階段再加入 Telegram、Microsoft Teams 及通用 Webhook。

## 第一版架構

- 採用[前後端分離、同一儲存庫建置與部署](docs/adr/0001-frontend-backend-monorepo.md)。
- 前端採 Vue 3 與 TypeScript。[Go 後端](docs/adr/0005-go-modular-monolith.md)可合併或分開執行 API 和背景工作。
- 企業內網以 Docker Compose 部署，支援直連、代理伺服器及離線情資匯入。[PostgreSQL](docs/adr/0006-postgresql-job-queue.md) 是唯一必要的資料儲存服務。
- 支援本機帳號及 OpenID Connect 單一登入。系統與資安管理者均須通過多因素驗證。團隊依服務歸屬及授權查看公司資料。
- 第一版可停用 AI、直連相容於 OpenAI API 的端點或透過 Corgi 呼叫代理。獨立 A2A 串接保留擴充介面。

## 需求、開發與驗收

- [第一版正式規格與使用者故事](docs/requirements/spec.md)
- [第一版需求與驗收案例](docs/requirements/mvp.md)
- [首頁、情報閱讀與告警處理流程](docs/requirements/experience.md)
- [安全、來源信任、通知可靠性與復原](docs/requirements/security-operations.md)
- [效能目標與上線驗收表](docs/requirements/release.md)
- [六批開發計畫](docs/implementation-plan.md)與[任務分工及進度](docs/tasks.md)
- [系統架構與部署方式](docs/architecture/overview.md)
- [離線架構圖](docs/architecture/pointer-system.html)與[業務流程圖](docs/architecture/flows.md)
- [資料模型與核心機制](docs/architecture/mechanisms.md)及[API 與 CLI 契約](docs/architecture/interfaces.md)
- [專案詞彙表](GLOSSARY.md)

## 主要設計決策

- [正式環境告警所需的部署證據](docs/adr/0002-deployment-evidence.md)
- [驗證正式環境修復所需的部署快照](docs/adr/0007-deployment-snapshot-for-closure.md)
- [AI 資料邊界與內網比對](docs/adr/0003-public-intelligence-only.md)
- [分開記錄比對判定、告警與通報](docs/adr/0004-assessment-alert-notification.md)
- [連網主機打包與離線環境驗證](docs/adr/0008-offline-intelligence-import.md)
- [情資包的簽署格式與私鑰保管](docs/adr/0010-bundle-signing-and-key-custody.md)
- [通知管道重試與未接手告警升級](docs/adr/0009-notification-retry-and-escalation.md)
