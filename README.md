![Pointer matches CVE advisories against an SBOM, checks code usage, and reports the impact on services.](docs/assets/brand/hero.png)

# Pointer — Frontline Security Intelligence Hub

**English** | [繁體中文](README.zh-TW.md)

Pointer is an on-premises vulnerability intelligence and threat-impact analysis hub for enterprise security, development, and operations teams. Even without a software inventory, teams can track security news, search CVEs, monitor CISA KEV, and subscribe to watchlists. Once CycloneDX JSON 1.6 / 1.7 SBOMs are imported or pushed via CI/CD, Pointer runs a two-stage impact analysis — **Stage 1 deterministic version & deployment matching** followed by **Stage 2 controlled code-usage analysis** — tracks alert lifecycles, exports Markdown / PDF impact reports and OpenVEX / CycloneDX VEX, and verifies that affected builds have exited production before closure.

> **Release Status**: v2 core capabilities (`M7`–`M11`: DogStack sidebar layout, 3-layer focused overview, CI/CD SBOM push, controlled code-usage analysis, two-stage reports, VEX export, and `en` / `zh-TW` i18n) are complete and verified (`V2-01`–`V2-10`). Production release verification (M6 load re-test and live integration evidence) is still in progress; see the [Release Checklist](docs/requirements/release.md) and [Handoff](docs/tracking/handoff/handoff.md).

## Quick Navigation

- **Deploy & Operate** — Configure environment variables, 4 Docker Compose topologies, TLS, and 3-account PostgreSQL isolation in the [Deployment Configuration Guide](docs/guides/deployment-configuration.en.md) ([中文](docs/guides/deployment-configuration.md)), or bootstrap a demo environment via [deploy/README.md](deploy/README.md#在空白環境啟動). Full operational manuals are indexed in [docs/guides/](docs/guides/README.md).
- **Product & Specs** — Review [v1 Specification](docs/requirements/spec.md), [v2 Specification](docs/requirements/v2-spec.md), and the [Glossary](GLOSSARY.md).
- **Architecture & UI** — See [DESIGN.md](DESIGN.md) (v2.0.0), [System Architecture](docs/architecture/overview.md), [v2 Mechanisms](docs/architecture/v2-mechanisms.md), [Offline System Diagram](docs/architecture/pointer-system.html), and [ADRs](docs/adr/) (including [ADR-0012 i18n](docs/adr/0012-i18n-architecture.md)).
- **Development & Handoff** — Follow the [Local Development Guide](docs/guides/local-development.en.md) ([中文](docs/guides/local-development.md)), [Handoff](docs/tracking/handoff/handoff.md), [v2 Implementation Plan](docs/tracking/devlog/v2-implementation-plan.md), and [Task Log](docs/tracking/devlog/tasks.md). Agent entry point: [AGENTS.md](AGENTS.md).

## Development & Verification

| Scope | Entry Point |
| --- | --- |
| Vue unit tests, build & 8-viewport UI regression | In an isolated copy under `~/workspace/`, run `npm ci --prefix apps/web`, `npm test --prefix apps/web`, `npm run build --prefix apps/web`, and `node deploy/tests/ui-alignment.mjs` ([Local Development Guide](docs/guides/local-development.en.md)) |
| Go static checks & pure unit tests | In `services/server` with Go 1.27+, run `go vet ./...` and `go test -count=1 ./...` (DB integration cases are skipped when `TEST_TEMPLATE` is unset) |
| PostgreSQL, OpenAPI contract, v2 & 4 topologies | Run `bash deploy/check.sh <run-id>` (add `LOAD=1` for reference load testing; see [deploy/README.md](deploy/README.md#重跑驗收)) |

To rebuild from scratch, follow the [v1 rebuild sequence](docs/requirements/spec.md#重建順序與交付檢查) together with the [v2 Specification](docs/requirements/v2-spec.md) and [DESIGN.md](DESIGN.md), then verify the two-team payment service walkthrough and `V2-01`–`V2-10`.
