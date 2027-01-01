# Pointer 操作與設定指南

[English](README.md) | 繁體中文

這裡是 Pointer 的部署設定、開發、整合與復原手冊，搭配[部署與驗證](../../deploy/README.zh-TW.md)使用。

| 主題 | 文件 |
| --- | --- |
| 四種拓撲、環境變數、TLS、資料庫三帳分權、OIDC 與代理 | [部署設定](deployment-configuration.md) |
| Go 1.27.5+、隔離工作區與八組視窗的介面回歸 | [本機開發與驗證](local-development.md) |
| CI/CD 推送清冊、部署快照、受控分析代理與 VEX | [CI/CD 與受控代理整合](ci-cd-and-agent-integration.md) |
| 備份、結構升級（`V14→V32`）與災難復原 | [備份與復原](backup-and-recovery.md) |
| 新庫分帳與舊庫搬遷 | [PostgreSQL 分帳](../../deploy/postgres-bootstrap.md) |
| 首次派送時間 | [V32 升級](../../deploy/README.zh-TW.md#從-v31-升級到-v32) |
| 獨立壓測主機 | [分離壓測端](../../deploy/tests/load/README.zh-TW.md) |

正式上線前請核對[資安落地清單](security-rollout.md)及[發布驗收表](../requirements/release.md)。
