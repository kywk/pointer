# Pointer 資安前線情報站

Pointer 是企業內網的繁體中文漏洞情報站。沒有軟體清冊也能閱讀新聞、查詢 CVE、追蹤已遭利用的漏洞（KEV）及訂閱關注主題。匯入 CycloneDX JSON 1.6 或 1.7 後，團隊可從通報追到服務、相依路徑與實際部署，確認受影響版本都已退出再結案。

**第一版仍在發布驗證，尚不可正式部署。** 目前缺口見[上線驗收表](docs/requirements/release.md)。

- **試用**　依[部署手冊](deploy/README.md)以 Docker Compose 啟動 Vue、Go 與 PostgreSQL，完成[首次登入](deploy/README.md#首次登入)。可用[兩版合成清冊](deploy/samples/README.md)練習匯入與比較，無須接入 Sonatype。
- **了解產品**　從[第一版規格](docs/requirements/spec.md)查看使用流程、驗收案例與範圍，名詞見[詞彙表](GLOSSARY.md)。
- **了解設計**　查看[系統架構](docs/architecture/overview.md)、[離線架構圖](docs/architecture/pointer-system.html)與[設計決策](docs/adr/)。
- **接續開發**　查看[交接重點](docs/handoff.md)與[任務紀錄](docs/tasks.md)。Agent 入口見 [AGENTS.md](AGENTS.md)。
