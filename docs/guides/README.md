# Pointer Guides / 操作與設定指南

This directory contains Pointer's operational, configuration, development, integration, and disaster-recovery manuals in both **English** and **Traditional Chinese**, complementing [deploy/README.md](../../deploy/README.md).

| Topic | English | 繁體中文 |
| --- | --- | --- |
| Deployment Configuration (4 topologies, env vars, TLS, 3-account DB, OIDC, proxy) | [deployment-configuration.en.md](deployment-configuration.en.md) | [deployment-configuration.md](deployment-configuration.md) |
| Local Development & Verification (Go 1.27.5+, isolated workspace, 8-viewport UI regression) | [local-development.en.md](local-development.en.md) | [local-development.md](local-development.md) |
| CI/CD SBOM Push, CD Snapshots, Controlled Analysis Agent & VEX | [ci-cd-and-agent-integration.en.md](ci-cd-and-agent-integration.en.md) | [ci-cd-and-agent-integration.md](ci-cd-and-agent-integration.md) |
| Backup, Schema Upgrades (`V14→V32`) & Disaster Recovery | [backup-and-recovery.en.md](backup-and-recovery.en.md) | [backup-and-recovery.md](backup-and-recovery.md) |

- [新庫分帳與舊庫搬遷 / PostgreSQL bootstrap and migration](../../deploy/postgres-bootstrap.md)
- [V32 派送時間 / Dispatch timestamp](../../deploy/README.md#從-v31-升級到-v32)
- [分離壓測端 / Independent load client](../../deploy/tests/load/README.md)

正式上線前請核對[資安落地清單](security-rollout.md)及[發布驗收表](../requirements/release.md)。
