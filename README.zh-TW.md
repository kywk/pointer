![Pointer 比對 CVE 公告與軟體清冊，檢查程式碼是否使用受影響的功能，並列出各服務的影響。](docs/assets/brand/hero.png)

# Pointer

[English](README.md) | 繁體中文

Pointer 是自行架設的資安情報站，告訴你漏洞影響哪些服務、由誰處理，以及修補是否已經上線。

[![授權：Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

## 為什麼需要 Pointer

新漏洞公布時，團隊要回答三個問題：我們有沒有用到受影響的版本、它跑在哪裡、程式碼會不會用到有問題的功能。答案散落在新聞、公告、建置檔與部署工具裡，而公司的套件清單往往不能交給外部服務。

Pointer 把公開情資帶進公司內網，在內網與各服務的軟體清冊（SBOM）比對。無法判定的項目會標示為未知，不會顯示為安全。

## 如何運作

- **先看情資**　沒有清冊也能閱讀新聞、查詢 CVE、追蹤已遭利用漏洞（KEV）與訂閱關注主題。來源可直接連線、經由代理，或使用簽章的離線情資包。
- **依規則比對**　匯入 CycloneDX JSON 1.6／1.7 清冊，或由 CI/CD 推送。命中、告警與通報都由確定性的版本規則決定。
- **檢查程式碼使用情形（選用）**　受控分析代理以唯讀權限查看程式碼是否用到受影響的功能。結果只補充證據，不會自動靜音告警。
- **追蹤修補**　告警會追蹤到部署證據顯示所有受影響版本都已退出正式環境，並由人員驗證為止。
- **分享結果**　影響報告可匯出為 Markdown 或 PDF，VEX 可匯出為 OpenVEX 或 CycloneDX。

```text
公開情資 ──┐
           ├─► 版本比對 ─► 告警 ─► 修補並部署 ─► 驗證結案
建置清冊 ──┘       │
                   └─► 程式碼使用分析（選用）
```

介面提供繁體中文與英文。AI 只接收公開情資，停用時比對照常運作。

## 快速開始

需要 Docker Compose 5+、OpenSSL 與 Git，主機需能下載公開映像。

1. 複製儲存庫並進入根目錄。
2. 執行[在空白環境啟動](deploy/README.zh-TW.md#在空白環境啟動)的指令。它會在新目錄建立測試憑證與隨機密碼、建置映像並啟動 Pointer。
3. 依[首次登入](deploy/README.zh-TW.md#首次登入)建立第一位管理者，再開啟 <https://localhost:8443/>。

指令中的就緒檢查應回傳 HTTP 200，瀏覽器應顯示登入頁。要看到比對結果，請啟用來源並匯入[合成清冊](deploy/samples/README.zh-TW.md)。

## 文件

| 我想要 | 閱讀 |
| --- | --- |
| 部署與操作 Pointer | [部署手冊](deploy/README.zh-TW.md)、[部署設定](docs/guides/deployment-configuration.md)、[備份與復原](docs/guides/backup-and-recovery.md)及全部[指南](docs/guides/README.zh-TW.md) |
| 串接 CI/CD 或程式碼分析代理 | [CI/CD 與受控代理整合](docs/guides/ci-cd-and-agent-integration.md)、[Husky Plugin 與清冊 CLI](integrations/husky/README.zh-TW.md)、[OpenAPI](contracts/openapi.yaml) |
| 了解產品 | [第一版規格](docs/requirements/spec.md)、[第二版規格](docs/requirements/v2-spec.md)、[詞彙表](GLOSSARY.md) |
| 了解設計 | [系統架構](docs/architecture/overview.md)、[介面契約](docs/architecture/interfaces.md)、[設計決策](docs/adr/) |
| 參與開發 | [本機開發](docs/guides/local-development.md)、[介面規格](DESIGN.md)、代理規則 [AGENTS.md](AGENTS.md)、[交接重點](docs/tracking/handoff/handoff.md) |

## 專案狀態與參與方式

> **目前暫緩正式發布。** 第二版案例已通過本機驗收。參考負載尚未通過，實機整合、異機復原與發布證據仍待補齊。部署前請核對[上線驗收表](docs/requirements/release.md)。既有資料庫請先閱讀 [V32 升級](deploy/README.zh-TW.md#從-v31-升級到-v32)與[分帳程序](deploy/postgres-bootstrap.md)。

提出 Pull Request 前，請在隔離副本執行[本機開發指南](docs/guides/local-development.md)的檢查。介面文字放在語言包，重要文件的中英文版一起更新。

## 授權

採用 [Apache License 2.0](LICENSE)，著作權聲明見 [NOTICE](NOTICE)。第三方元件依各自的授權。
