![Pointer matches CVE advisories against an SBOM, checks code usage, and reports the impact on services.](docs/assets/brand/hero.png)

# Pointer — Frontline Security Intelligence Hub

**English** | [繁體中文](README.zh-TW.md)

Pointer is an on-premises vulnerability intelligence and threat-impact analysis hub for enterprise security, development, and operations teams. Even without a software inventory, teams can track security news, search CVEs, monitor CISA KEV, and subscribe to watchlists. Once CycloneDX JSON 1.6 / 1.7 SBOMs are imported or pushed via CI/CD, Pointer matches versions and deployments, optionally gathers code-usage evidence, tracks alert lifecycles, exports Markdown / PDF impact reports and OpenVEX / CycloneDX VEX, and verifies that affected builds have exited production before closure.

> **Production release is on hold (M24).** The v2 scenarios passed locally. The reference load test (R10) failed, and live integrations, recovery and release evidence remain open. Check the [release checklist](docs/requirements/release.md) and [handoff](docs/tracking/handoff/handoff.md) before deploying. For existing databases, review [the V32 upgrade](deploy/README.md#從-v31-升級到-v32) and [role separation](deploy/postgres-bootstrap.md).

## Quick Navigation

- **Deploy & Operate** — Configure environment variables, 4 Docker Compose topologies, TLS, and 3-account PostgreSQL isolation in the [Deployment Configuration Guide](docs/guides/deployment-configuration.en.md) ([中文](docs/guides/deployment-configuration.md)), or bootstrap a demo environment via [deploy/README.md](deploy/README.md#在空白環境啟動). Full operational manuals are indexed in [docs/guides/](docs/guides/README.md).
- **Product & Specs** — Review [v1 Specification](docs/requirements/spec.md), [v2 Specification](docs/requirements/v2-spec.md), and the [Glossary](GLOSSARY.md).
- **Architecture & UI** — See [DESIGN.md](DESIGN.md), [System Architecture](docs/architecture/overview.md), [v2 Mechanisms](docs/architecture/v2-mechanisms.md), [Offline System Diagram](docs/architecture/pointer-system.html), and [ADRs](docs/adr/) (including [ADR-0012 i18n](docs/adr/0012-i18n-architecture.md)).
- **Development & Handoff** — Follow the [Local Development Guide](docs/guides/local-development.en.md) ([中文](docs/guides/local-development.md)), [Handoff](docs/tracking/handoff/handoff.md), [v2 Implementation Plan](docs/tracking/devlog/v2-implementation-plan.md), and [Task Log](docs/tracking/devlog/tasks.md). Agent entry point: [AGENTS.md](AGENTS.md).

## Development & Verification

| Scope | Entry Point |
| --- | --- |
| Vue unit tests, build & 8-viewport UI regression | In an isolated copy under `~/workspace/`, run `npm ci --prefix apps/web`, `npm test --prefix apps/web`, `npm run build --prefix apps/web`, `npm ci --prefix deploy/tests`, and `node deploy/tests/ui-alignment.mjs` ([Local Development Guide](docs/guides/local-development.en.md)) |
| Go static checks & pure unit tests | In `services/server` with Go 1.27.5+, run `go vet ./...` and `go test -count=1 ./...` (DB integration cases are skipped when `TEST_TEMPLATE` is unset) |
| PostgreSQL, OpenAPI contract, v2 & 4 topologies | Run `bash deploy/check.sh T03` (configure the [separate load generator](deploy/tests/load/README.md) for reference testing; see [deploy/README.md](deploy/README.md#重跑驗收)) |

To rebuild from scratch, follow the [current rebuild checklist](docs/requirements/spec.md#現行產品重建入口) together with the [v2 Specification](docs/requirements/v2-spec.md) and [DESIGN.md](DESIGN.md), then verify the two-team payment service walkthrough and `V2-01`–`V2-10`.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for the copyright notice. Third-party components keep their own licenses.
