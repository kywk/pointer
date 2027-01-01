# Pointer guides

English | [繁體中文](README.zh-TW.md)

Manuals for configuring, developing, integrating and recovering Pointer. Use them together with [Deployment and verification](../../deploy/README.md).

| Topic | Document |
| --- | --- |
| Four topologies, environment variables, TLS, three database accounts, OIDC and proxies | [Deployment configuration](../en/guides/deployment-configuration.md) |
| Go 1.27.5+, isolated workspace and UI regression in eight viewports | [Local development and verification](../en/guides/local-development.md) |
| SBOM push from CI/CD, deployment snapshots, managed analysis agent and VEX | [CI/CD and agent integration](../en/guides/ci-cd-and-agent-integration.md) |
| Backups, schema upgrades (`V14→V32`) and disaster recovery | [Backup and recovery](../en/guides/backup-and-recovery.md) |
| Separate accounts in new databases and migration of old ones | [PostgreSQL accounts](../en/deploy/postgres-bootstrap.md) |
| Time of the first dispatch | [Upgrade to V32](../../deploy/README.md#upgrade-from-v31-to-v32) |
| Separate load generator | [Load test client](../../deploy/tests/load/README.md) |

Before going live, check the [security rollout list](security-rollout.md) and the [release checklist](../requirements/release.md) (both in Chinese).
