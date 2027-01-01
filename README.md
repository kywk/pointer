![Pointer matches CVE advisories against an SBOM, checks code usage, and reports the impact on services.](docs/assets/brand/hero.png)

# Pointer

English | [繁體中文](README.zh-TW.md)

Pointer is a self-hosted security intelligence hub that shows which of your services a vulnerability affects, who is handling it and whether the fix is live.

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

## Why Pointer

When a new vulnerability is published, a team has to answer three questions: do we use the affected version, where is it running, and does our code reach the vulnerable part. The answers are spread over news sites, advisories, build files and deployment tools, and a company's package list often must not go to an outside service.

Pointer brings public intelligence into the company network and compares it there with the software bill of materials (SBOM) of each service. What it cannot determine, it marks as unknown and never as safe.

## How it works

- **Read intelligence first**: news, CVEs, known exploited vulnerabilities (KEV) and watchlists work without any SBOM. Sources can be reached directly, through a proxy or with signed offline bundles.
- **Match by rules**: import CycloneDX JSON 1.6 / 1.7 SBOMs or push them from CI/CD. Deterministic version rules decide matches, alerts and notifications.
- **Check code usage (optional)**: a managed analysis agent with read-only access checks whether the code uses the affected functionality. Its findings add evidence and never silence an alert.
- **Follow the fix**: alerts are tracked until deployment evidence shows that every affected version has left production and a person has verified it.
- **Share the result**: export impact reports as Markdown or PDF, and VEX as OpenVEX or CycloneDX.

```text
Public intelligence ──┐
                      ├─► Version matching ─► Alert ─► Fix and deploy ─► Verify and close
SBOMs from builds ────┘         │
                                └─► Code usage analysis (optional)
```

The interface is available in Traditional Chinese and English. AI only receives public intelligence, and matching works without it.

## Quick start

You need Docker Compose 5+, OpenSSL and Git on a machine that can download public images.

1. Clone the repository and open its root directory.
2. Run the commands in [Start in an empty environment](deploy/README.md#start-in-an-empty-environment). They create a test certificate and random passwords in a new directory, build the images and start Pointer.
3. Create the first administrator as described in [First sign-in](deploy/README.md#first-sign-in), and open <https://localhost:8443/>.

The readiness check in the commands should return HTTP 200, and the browser should show the sign-in page. To see matches, enable a source and import the [synthetic SBOMs](deploy/samples/README.md).

## Documentation

| I want to | Read |
| --- | --- |
| Deploy and operate Pointer | [Deployment manual](deploy/README.md), [deployment configuration](docs/en/guides/deployment-configuration.md), [backup and recovery](docs/en/guides/backup-and-recovery.md) and all [guides](docs/guides/README.md) |
| Connect CI/CD or a code analysis agent | [CI/CD and agent integration](docs/en/guides/ci-cd-and-agent-integration.md), [Husky plugin and SBOM CLI](integrations/husky/README.md), [OpenAPI](contracts/openapi.yaml) |
| Understand the product | [v1 specification](docs/en/requirements/spec.md), [v2 specification](docs/en/requirements/v2-spec.md), [glossary](docs/en/GLOSSARY.md) |
| Understand the design | [Architecture](docs/en/architecture/overview.md), [interface contracts](docs/en/architecture/interfaces.md), [decision records](docs/adr/) (in Chinese) |
| Develop | [Local development](docs/en/guides/local-development.md), and in Chinese the [UI specification](DESIGN.md), the agent rules in [AGENTS.md](AGENTS.md) and the [handoff](docs/tracking/handoff/handoff.md) |

## Status and contributing

> **A production release is on hold.** The v2 scenarios passed locally. The reference load test has not passed, and live integrations, recovery on another machine and release evidence are still open. Check the [release checklist](docs/requirements/release.md) (in Chinese) before you deploy. For an existing database, first read the [upgrade to V32](deploy/README.md#upgrade-from-v31-to-v32) and [account separation](docs/en/deploy/postgres-bootstrap.md).

Before you open a pull request, run the checks in the [local development guide](docs/en/guides/local-development.md) in an isolated copy. Interface text goes into the language packs, and the English and Chinese versions of important documents are updated together.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for the copyright notice. Third-party components keep their own licenses.
