# System architecture of Pointer v1

English | [繁體中文](../../architecture/overview.md)

Pointer runs inside the company network. It brings public intelligence in and compares it with the company's software inventory. Even when the internet or the AI is unavailable, it can use the intelligence it already has to assess impact, show alerts and handle fixes.

This document records the confirmed architecture. The directory tree lists the main modules, and the [ADRs](../../adr/) (in Chinese) hold the full decisions. For business rules and acceptance scenarios, see the [v1 requirements](../../requirements/mvp.md) (in Chinese).

You can open the [system diagram](../../architecture/pointer-system.html) offline. See also the [four business flows](../../architecture/flows.md) and the [core mechanisms and data model](../../architecture/mechanisms.md) (both in Chinese), and the [API and CLI contracts](interfaces.md).

## Deployment and data flow

```text
User ── HTTPS ── Reverse proxy ──┬── Vue website
                                 └── Go API ──┐
                                              ├── PostgreSQL
                                 Go Worker ───┘
```

V1 ships with Docker Compose. The front end and back end are [built and released as one version](../../adr/0001-frontend-backend-monorepo.md). You can use the bundled PostgreSQL or connect to an existing one. Kubernetes is left for a later stage.

1. Users sign in and import SBOMs through the website. Only the Team Owner of the service or a Security Admin can register a deployment by hand. A CD process can also report single deployment events or a [complete deployment snapshot](../../adr/0007-deployment-snapshot-for-closure.md) through the API.
2. The Worker updates public intelligence on a schedule or processes offline bundles. The AI only sees public intelligence. It cannot read the company's inventory or which services use what.
3. Inside the network, the Worker compares SBOMs, advisories and deployment evidence. Rules decide whether to open or update alerts and whether to notify.
4. When a notification is needed, the system writes the alert change and the pending notification in one database transaction. The Worker groups notifications by the recipient settings of the service, the CVE and the receiving team, and handles delivery and retries. After recipients sign in, the API provides details according to their role and service grants.

The [notification center](../../requirements/experience.md) tracks the reading state of each recipient separately from the alert progress of each service. The AI can summarize public intelligence every day. Internal match figures and progress come from services inside the network and follow permissions.

### How intelligence sources connect

| Mode | How it updates | Effect on the company's inventory |
| --- | --- | --- |
| Direct | Connects straight to public sources | Downloads public data sets and matches inside the network |
| Proxy | Connects through the company's HTTP or HTTPS proxy | Matching still happens inside the network |
| Offline | Imports intelligence bundles obtained outside | No connection from the network to public vulnerability services |

All three modes avoid sending the company's package list to outside services item by item. Bundles supply vulnerability data, and SBOMs supply the company inventory. They serve different purposes. In an offline environment, sign-in, AI and notification channels depend on what the network can reach.

The same Go project also provides a standalone `pointer-cli`, which creates full or incremental bundles with a manifest and signature on a connected host. The isolated environment updates its local data only after verification, and keeps the old version on failure. See the [decision on offline updates](../../adr/0008-offline-intelligence-import.md).

## Programs and modules

The front end uses Vue 3, TypeScript, Vite, Vue Router and Pinia, with semantic native HTML and shared styles and no large UI package. The Vue component [ChartFrame](../../../apps/web/src/ChartFrame.vue) presents trends and tables of values. A rebuild must keep the [chart controls and table view](../../requirements/experience.md#版面與互動).

```text
pointer/
├── apps/web/                 Vue website
├── services/server/          Go back end
│   ├── cmd/                  Entry points of the server and the standalone pointer-cli
│   └── internal/
│       ├── intelligence/     Intelligence sources, collection and import
│       ├── mirror/           Download and offline mirror on the connected host
│       ├── coordinate/       Package coordinates and version ranges
│       ├── overview/         Home page by role
│       ├── watch/            Watchlists and subscriptions
│       ├── inventory/        Builds, SBOMs and dependencies
│       ├── deployment/       Deployment evidence and active deployed versions
│       ├── matching/         Component and version matching
│       ├── alerts/           Alerts, fixes and risk acceptance
│       ├── notification/     Recipients, delivery and retries
│       ├── ai/               AI integration for public intelligence
│       ├── surface/          Affected functionality extracted from public intelligence
│       ├── reachability/     Managed code usage analysis, cache, manual confirmation and VEX export
│       ├── report/           Impact report in two parts (JSON, Markdown, PDF)
│       ├── exposure/         SBOM comparison and service impact
│       ├── bundle/           Format and signature of offline bundles
│       ├── recovery/         Restore and delivery reconciliation
│       ├── retention/        Retention and cleanup
│       ├── platform/         Shared job queue and connections
│       └── identity/         Sign-in, roles and team permissions
├── contracts/                API contracts for the website and integrations
├── db/migrations/            Flyway database changes
├── deploy/                   Deployment settings
└── docs/                     Requirements and design decisions
```

The [modular Go monolith](../../adr/0005-go-modular-monolith.md) has three run modes. Small environments use `all` to run the API and background work together. When split, `api` serves the website and integrations, `worker` collects intelligence, matches and delivers notifications, and both share the database.

## Data storage and background work

[PostgreSQL](../../adr/0006-postgresql-job-queue.md) is the only data store that v1 requires, and Flyway manages its schema. V1 needs no Redis, Kafka, Elasticsearch or vector database.

| Data and work | Design |
| --- | --- |
| CVEs, score history, services, components, deployments, alerts | Relational tables that keep the basis of each assessment |
| SBOM revisions and original intelligence documents | JSONB or raw document columns, depending on whether the original must be kept |
| Intelligence search | PostgreSQL full-text search |
| Background work | A PostgreSQL job queue that several Workers can share |
| Notification delivery | A transactional outbox records pending notifications. The Worker retries each channel, and escalation depends on whether each alert has been taken over |
| Audit log | Separate tables for important setting changes, risk acceptance and alert closure |

## Sign-in and integration boundaries

- Local accounts and [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html) single sign-on are supported. System and security administrators must complete MFA. Roles, service ownership and collaboration grants together decide what a person can see.
- CI/CD reports deployments within its authorized scope using separate service credentials. Integration secrets are stored encrypted, and the master key is managed apart from the database. See the [security and operations specification](../../requirements/security-operations.md) (in Chinese).
- The AI can be disabled, connected directly to an OpenAI-compatible endpoint, or called as an agent through Corgi. A separate A2A interface is left for extension. Summaries of public intelligence and the managed code analysis of stage 2 follow the [boundaries of two-stage impact analysis](../../adr/0011-two-stage-impact-and-controlled-code-analysis.md).
- By default, email, browser pop-ups and external messaging show only the vulnerability ID, severity and a link to Pointer. Service names, versions and impact details stay on pages that require sign-in and permission.
