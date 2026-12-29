![Pointer 比對 CVE 公告與軟體清冊，檢查程式碼是否使用受影響的功能，並列出各服務的影響。](docs/assets/brand/hero.png)

# Pointer 資安前線情報站

[English](README.md) | **繁體中文**

Pointer 是企業內網的繁體中文／英文漏洞情報與威脅影響分析中樞。沒有軟體清冊也能閱讀新聞、查詢 CVE、追蹤已遭利用的漏洞（KEV）及訂閱關注主題；匯入或透過 CI/CD 推送 CycloneDX JSON 1.6／1.7 清冊後，系統以兩階段分析確認「版本命中（第一階段）」與「程式碼實際使用（第二階段）」，追蹤告警生命週期、匯出 Markdown／PDF 影響報告與 OpenVEX／CycloneDX VEX，並驗證受影響版本退出正式環境後再結案。

**發布狀態**：第二版核心功能（`M7`～`M11`：DogStack 左側欄、三層聚焦總覽、CI/CD 推送、受控程式碼分析、兩段式報告、VEX 匯出與英／繁中雙語支援）已完成並通過 `V2-01`～`V2-10` 端到端驗收；實機發布驗證（M6 負載重測與外部整合證據）仍在進行，缺口見[上線驗收表](docs/requirements/release.md)與[交接重點](docs/tracking/handoff/handoff.md)。

- **部署與操作**　依[部署設定指南](docs/guides/deployment-configuration.md)（[English](docs/guides/deployment-configuration.en.md)）設定環境變數、四種拓撲、TLS 與資料庫分權，或依[空白環境啟動步驟](deploy/README.md#在空白環境啟動)快速試用並完成[首次登入](deploy/README.md#首次登入)。完整操作與整合手冊見 [docs/guides/](docs/guides/README.md)（含本機開發、CI/CD 與受控代理、備份與復原）。
- **了解產品**　從[第一版規格](docs/requirements/spec.md)與[第二版規格](docs/requirements/v2-spec.md)查看使用流程、驗收案例與取代關係，名詞見[詞彙表](GLOSSARY.md)。
- **了解設計**　查看[介面規格與畫面驗收](DESIGN.md)（v2.0.0）、[系統架構](docs/architecture/overview.md)、[第二版機制](docs/architecture/v2-mechanisms.md)、[離線架構圖](docs/architecture/pointer-system.html)與[設計決策](docs/adr/)（含 [ADR-0012 多語系架構](docs/adr/0012-i18n-architecture.md)）。
- **接續開發**　查看[交接重點](docs/tracking/handoff/handoff.md)、[第二版計畫](docs/tracking/devlog/v2-implementation-plan.md)與[任務紀錄](docs/tracking/devlog/tasks.md)。Agent 入口與細則見 [AGENTS.md](AGENTS.md) 與 [.agent-rules/](.agent-rules/project-structure.md)。

## 開發與驗證

| 要驗證的內容 | 入口 |
| --- | --- |
| Vue 單元測試、建置與多解析度 UI 回歸 | 在 `~/workspace/` 隔離副本執行 `npm ci --prefix apps/web`、`npm test --prefix apps/web`、`npm run build --prefix apps/web` 與 `node deploy/tests/ui-alignment.mjs`（詳見[本機開發指南](docs/guides/local-development.md)與[介面驗收](DESIGN.md#驗收與聯動)） |
| Go 邏輯與純單元測試 | 在 `services/server` 以 Go 1.27+ 執行 `go vet ./...`、`go test ./...`。缺少 `TEST_TEMPLATE` 時略過資料庫案例 |
| PostgreSQL、HTTP 契約、V2 與四種部署組合 | 依[重跑驗收](deploy/README.md#重跑驗收)執行 `bash deploy/check.sh <run-id>`。參考負載另加 `LOAD=1` |

若要從零重建，先按[第一版規格的重建順序](docs/requirements/spec.md#重建順序與交付檢查)與[第二版規格](docs/requirements/v2-spec.md)走一次，再用兩個團隊核對付款服務案例與 `V2-01`～`V2-10`。歷次測量保留在[任務紀錄](docs/tracking/devlog/tasks.md)。
