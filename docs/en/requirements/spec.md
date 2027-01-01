# Pointer, the frontline security intelligence hub: v1 specification

English | [繁體中文](../../requirements/spec.md)

Pointer serves the security, development and operations teams of a single company. Members first follow public threats in Traditional Chinese, and then use the internal inventory to answer which services are affected, who is handling it and whether the fix is live. Without an SBOM, with the AI disabled or with the internet down, they can still read the intelligence already collected.

## Entry point for rebuilding the current product

This page keeps the data and business rules of v1. Rebuilding the current product also requires the scope below. Past milestones only describe the version of their time and are no basis for the current database or for release approval.

| Scope | Compare when rebuilding | Done when |
| --- | --- | --- |
| User interface | [V2 specification](v2-spec.md), [screen specification](../../../DESIGN.md) (in Chinese), [glossary](../GLOSSARY.md) | Two languages, three theme options, navigation by role, the three-layer overview and the two-part report pass V2-01 to V2-10 and the checks in eight viewports |
| SBOMs and delivery | [Husky specification](../../requirements/husky-spec.md), [integration mechanisms](../../architecture/husky-mechanisms.md) (both in Chinese) | Push, replay, environment classes, fixes and rollbacks match HP01–12. Live results are recorded against [H1–H7](../../requirements/husky-plugin-contract.md) |
| Release and operations | [Security specification](../../requirements/security-spec.md), [security mechanisms](../../architecture/security-mechanisms.md) (both in Chinese), [deployment guide](../../../deploy/README.md) | Both empty and old databases pass account separation, migration, the time of the first actual dispatch and restore on another machine. [R01–R11](../../requirements/release.md) decide whether a release is allowed |

## Scope of delivery

The documents below define v1 together. For the background, see the [user stories](../../requirements/stories.md), and for the order of work the [development plan](../../tracking/devlog/implementation-plan.md) (both in Chinese). Q01–Q54 in the [task log](../../tracking/devlog/tasks.md#需求追溯) are numbers of requirement decisions, separate from the story numbers.

| Design question | Specification and acceptance basis |
| --- | --- |
| What do users see, and how do they finish their work? | [Screens, navigation and flows](../../requirements/experience.md) (in Chinese) |
| Who can see or change which data? When does the system assess, notify and close? | [Roles, business rules and feature cases](../../requirements/mvp.md) (in Chinese) |
| What happens when sources, identity, notifications, offline updates or recovery fail? | [Security and operations S01–S16](../../requirements/security-operations.md) (in Chinese) |
| How is it deployed and divided, and how does data stay consistent? | [Architecture](../architecture/overview.md), [data model and transaction boundaries](../../architecture/mechanisms.md), [design decisions](../../adr/) |
| How does it work with existing front ends, CD and offline tools? | [OpenAPI](../../../contracts/openapi.yaml) defines HTTP paths and data formats, the [interface contracts](../architecture/interfaces.md) add operation semantics and the CLI, and the [manual](../../../deploy/README.md) lists deployment parameters |
| When can it be released? | One candidate must pass [connected, isolated, load and recovery acceptance R01–R11](../../requirements/release.md). Simulated endpoints do not prove that live integration works. |

## Order of rebuilding and delivery checks

Start from this page, the [v2 specification](v2-spec.md) and [DESIGN.md](../../../DESIGN.md). Where they differ, v2 decides behavior and DESIGN.md decides the screens. The paths below are browser addresses. OpenAPI decides back-end HTTP paths and fields. Screenshots, timings and decision numbers of past tasks are kept for tracing.

1. **Build data and authorization first.** Upgrade an empty database step by step to the latest version with [Flyway](../../../db/migrations/) (V19 stays an empty number, and v2 is supported from V23). Follow the [Go module boundaries](../architecture/overview.md#programs-and-modules) and [transaction rules](../../architecture/mechanisms.md). Prepare two teams, their members, a pure system administrator and a security administrator, and check what each can see.
2. **Build an intelligence hub that can be read offline.** Serve the front end and `/api/v1` from the same origin, and keep direct links to details and reloads working. Show the sign-in form first when signed out. Read the identity after sign-in, and let only authorized people open data. Accept this first with no SBOM, the AI disabled and the internet down.
3. **Connect assessment, alerts and notifications.** Walk through the payment case below, then use the [MVP](../../requirements/mvp.md) to verify risk acceptance, source conflicts and unknown versions. Test importing a single SBOM and revising an advisory separately. The former reassesses only that SBOM. The latter must reassess all related current SBOMs, including those whose old assessment has to be withdrawn.
4. **Recovery and release.** Verify the failure paths with [S01–S16](../../requirements/security-operations.md), then record features, capacity and external integration evidence for one candidate against [R01–R11](../../requirements/release.md). If there are only local synthetic tests, keep the items as unverified.

### Addresses and permissions

| Area | Lists and details | Must keep |
| --- | --- | --- |
| Overview and personal security | `/`, `/security` | Order by role, warning about missing assessment, MFA |
| Threat intelligence | `/news`, `/daily[/number]`, `/vulnerabilities`, `/kev`, `/vulnerabilities/:key`, `/watchlists[/number]`, `/intelligence[/number]`, `/sources`, `/imports` | Tracing both ways between news and advisories, watch scope, source trust and permissions for offline import |
| Software assets | `/services[/number]`, `/projects/:id`, `/components[/number]`, `/sboms/:id`, `/services/:id/{sboms,deployments,comparison}` | Project ownership, dependency paths, comparison of two versions and deployment snapshots |
| Alerts and triage | `/alerts[/number]`, `/assessments[/number]` | Shareable filters, evidence, versions and history. Alerts show the operations listed in the returned `actions` and send the current version |
| Notification center | `/notifications[/number]`, `/notification-policies` | Unread is personal, and recipient settings are limited to the managed scope |
| Administration | `/accounts`, `/integrations`, `/notification-settings`, `/ai`, `/code-analysis`, `/deliveries`, `/recovery`, `/retention`, `/audit` | System administrators can open every page. People who are only security administrators can open data retention. A deep link without permission shows the reason and a way back to the overview |

Square brackets mark an optional segment, and braces mean one of the options. Addresses not listed go to the overview. Navigation only decides the entry points. The API still checks roles and service grants on every request. Check the data scope of ordinary members, collaborating teams and administrators against the [MVP](../../requirements/mvp.md).

## Front-end behavior contract

Keep every item when rebuilding. Sizes and styles are in [DESIGN.md](../../../DESIGN.md#載入清單與錯誤).

| Situation | Behavior |
| --- | --- |
| Opening an address | Confirm the identity and load the code of the page first, then show the frame, tabs and content at once. “Loading…” appears only after 0.5 seconds |
| List conditions | Kept in the address, so they can be shared, reloaded and returned to. Defaults are not written. Conditions without a field, such as a specific service, stay when other conditions change |
| Loading a list | When conditions change, cancel the old request and clear the old results. Late responses must not overwrite. If paging fails, keep the rows already loaded and retry only that page. The front end requests 20 rows at a time, 10 for small attached lists and 50 for component and dependency lists. The server returns 50 by default and at most 100 |
| Returning to a list or the overview | Show the previous rows and scroll position first, and query the same number of rows again (at most 100). The memory belongs to this sign-in only, holds at most 30 entries and ends at sign-out |
| Overview | Updates every minute while the page is visible and at once when the tab is shown again. If an update fails, keep the old content and mark it as possibly outdated |
| Timeouts | 15 seconds for ordinary requests, 60 seconds for form uploads and exports, 30 minutes for file imports |
| Connection failure | Show “Could not connect. Try again later.” or “The response timed out. Try again later.”, never the browser's own text. Reasons given by the server are shown in its own words, or translated by code in other languages |
| New version of the website | When an old tab cannot load its code, reload the target address once. If that fails again within 30 seconds or the browser is offline, stay on the page and explain |
| Expired session | Any 401 returns to the sign-in page |
| Writes | Disable the button after sending to avoid duplicates. Requests that create jobs carry an `Idempotency-Key`. On a version conflict, show the reason and ask for a reload |

### Service risk trend

`GET /api/v1/services/{id}/trend` returns only two sets of data for an authorized service. Builds and alerts are counted in different units, so the two must not be added together.

- `builds` takes the 12 most recent builds that have been matched and shows their confirmed vulnerabilities according to current intelligence, in four levels plus unscored. Suspected, exploited and deployment information are listed separately. Without a matched build, explain that it has not been assessed.
- `weeks` lists eight consecutive seven-day periods from old to new, the last ending at the query time. New and closed alerts are counted when their own event time falls in `[from, to)`. Open at the end means opened before `to` and either still open or closed at or after `to`. An alert closed exactly on a boundary counts as open at the end of the earlier period and closed in the next.
- With builds but without weekly data, keep the build chart and show that the number of open alerts is unknown. A failed request can be retried on its own without clearing the other sections. Zeros in complete weekly data must be shown as they are.

## Paging and response time

- List responses always have the form `{total, items, nextCursor}`. The server creates the cursor, and the front end must not parse it.
- For the reference scale and time limits, see the [capacity and time targets](../../requirements/release.md#容量與時間目標). The P95 of lists is at most 2 seconds and of the home page at most 3 seconds.
- Narrow the scope to the visible services first, and then join assessments and components. The same alert data is computed only once in one overview query.

## Core behavior

One version delivers a Vue 3 and TypeScript website, a Go API with background work (the CLI supports `pointer all|api|worker|bootstrap|reset-account|health|recover [--stopped-at TIME]`) and the offline packaging tool `pointer-cli`. Docker Compose works with the bundled or an existing PostgreSQL, which also handles search, the job queue and pending notifications.

- **Authentication and security contract.** Local passwords are hashed with Argon2id, and secrets are encrypted with AES-256-GCM (`MASTER_KEY`). By default, 5 failures in a row lock the account for 15 minutes, and the session cookie uses `Secure; HttpOnly; SameSite=Lax` (8 hours by default). Writes must pass checks of `Origin` and `X-CSRF-Token` (from `GET /api/v1/sessions/options` before sign-in and `GET /api/v1/me` after). TOTP uses SHA-1, 6 digits and 30 seconds (±30 seconds tolerated, single use, challenge expires after 3 minutes). OIDC uses PKCE S256 and a pre-bound `issuer`+`subject` (never linked automatically by email). System and security administrators need `"mfa"` in `amr` or an additional TOTP.

- **Intelligence and company impact are separate.** News, subscriptions and AI summaries can guide research. The AI receives only public intelligence and cites its sources. Inside the network, advisories, component identity and versions decide. The authorized scope limits details, search, statistics and notification links alike.
- **Decide applicability first, then urgency.** Revised advisories, imported SBOMs and changed deployments all trigger reassessment. Only historical builds that are explicitly backfilled with evidence that they stopped running are exempt from warnings. If trusted version evidence conflicts, new cases go to review as suspected, and existing cases stay and are marked as disputed. After a confirmed match, KEV (even without a score) or CVSS ≥ 9.0 notifies immediately, 7.0–8.9 goes into the daily digest, and the rest is tracked in Pointer.
- **Assessment, alerts and delivery are tracked separately.** One service, environment and vulnerability share one open production alert that lists every affected version. Receiving teams can get grouped notifications, and each channel retries on its own. Personal read state does not mean that someone took over. Risk acceptance must state its scope, period and reason and be approved by a security administrator other than the requester. If it still matches at expiry, the alert reopens.

## Accept the payment service from an empty environment

Use the [synthetic SBOMs](../../../deploy/samples/README.md) and the [test advisory](../../../deploy/tests/alerts.mjs). The two SBOMs themselves contain no advisory. Verify with two development teams that have no grants for each other, where only the payment team owns this service.

| Input or action | Result seen on the page, in the API or at the test receiver |
| --- | --- |
| Import news and subscribe first, without an SBOM | Both teams can read public intelligence, the home page shows that nothing has been assessed, and news creates no company alert |
| Import payment service 1.4. A trusted advisory says that Maven `org.example/ledger` is fixed in 1.5, CVSS 9.0 | 1.4 matches, with the shortest path and two direct parents to trace. The npm package with the same name does not match. A build warning goes out at once although the deployment is unknown. Swapping the order of advisory and SBOM gives the same result |
| A production snapshot lists 10 instances of 1.4 | The warning becomes a production alert. The payment team can take it over, and the other team cannot learn of it from an address or a total. Outside Pointer, only public hints are shown |
| Import 1.5, send a deployment event for the new version, then report 8 instances of 1.5 and 2 of 1.4 | The SBOM comparison shows that the new version is fixed, while the production alert still lists the old one. Even a single removal event does not allow verified closure |
| A complete snapshot shows only 10 instances of 1.5 | It is marked “Fixed, pending verification” and closes only after verification. A late old snapshot does not reopen it |
| Roll back to 1.4, then replay the same event | The old case stays, and a linked new alert opens with new notifications and timing. The replay does not notify again |

Also check score boundaries and missing data with the [matching cases](../../../deploy/tests/matching.mjs). The full procedure is in [deployment acceptance](../../../deploy/README.md#rerun-the-acceptance-tests).

## Integration boundaries of v1

- Sign-in supports local accounts and OIDC, and system and security administrators need MFA. Intelligence can come directly, through a company proxy, or from full and incremental bundles of trusted signers.
- The AI can be disabled or use an OpenAI-compatible endpoint or Corgi. Notifications support Pointer itself, browser pop-ups, email and Slack. After a backup is restored, pending items are reconciled first, and a person decides where the delivery state is unclear.
- SBOMs are imported as CycloneDX JSON 1.6 or 1.7 files. V2 adds active pushes from CI/CD (see the [v2 specification](v2-spec.md)). Authorized people can register deployments with evidence, or CD can report events and complete snapshots.

Later stages cover the Sonatype API, SPDX, general standalone A2A, interactive AI questions, Telegram, Microsoft Teams, general webhooks and Kubernetes deployment. Integration of deployment data from Kubernetes and Argo CD is evaluated separately. Rewriting code and running fixes automatically are not part of this plan.
