# Pointer 操作與設定指南

本目錄提供 Pointer 的實務設定、開發與維運操作手冊，與 [deploy/README.md](../../deploy/README.md) 互補對齊：

| 指南 | 適用對象 | 內容摘要 |
| --- | --- | --- |
| [部署設定指南](deployment-configuration.md) | 維運、資安工程師 | 四種部署拓撲、完整環境變數對照表、TLS、PostgreSQL 三帳分權、OIDC／MFA、代理與斷網設定、容量規劃 |
| [本機開發與驗證指南](local-development.md) | 前後端開發者 | Go 1.27+ 與 Node 22/24 工具鏈、`~/workspace/` 隔離測試、單元測試、多解析度 UI 回歸與 `check.sh` |
| [CI/CD 與受控分析代理整合指南](ci-cd-and-agent-integration.md) | DevOps、資安工程師 | Husky／CI SBOM 推送 Token、CD 部署快照回報、`/code-analysis` 受控分析代理與 VEX 串接 |
| [備份、升級與災難復原指南](backup-and-recovery.md) | 維運、DBA | 排程與手動備份、`MASTER_KEY` 分離保管、`V15→V27` 升級檢查、從備份還原與待送通知對帳 |
