# Pointer v2 specification: two-stage impact analysis, three-layer overview and product line integration

English | [繁體中文](../../requirements/v2-spec.md)

This document extends the [v1 specification](spec.md) and defines the core behavior and acceptance cases of Pointer v2 (M7–M11). The [glossary](../GLOSSARY.md) decides domain terms. For the architecture and flow diagrams, see [v2 architecture and mechanisms](../../architecture/v2-mechanisms.md), for the work in batches the [v2 implementation plan](../../tracking/devlog/v2-implementation-plan.md), and for the UI and sidebar [DESIGN.md](../../../DESIGN.md) (all in Chinese).

> **What this replaces in v1**: This specification and `DESIGN.md` replace the top navigation, the flat home page, the open question on `unlisted is unknown` and the “active SBOM push from CI/CD is postponed” boundary in the v1 documents ([experience.md](../../requirements/experience.md), [mvp.md](../../requirements/mvp.md)). All other v1 rules on data isolation, authorization and alert states remain unchanged.

## Positioning and roles in the product line

Pointer is the company's **hub for collecting security intelligence and analyzing threat impact**. It shares the work with the systems around it as follows:

- **Upstream SBOM sources (such as the Husky CI/CD plugin, existing CI/CD or Sonatype)**: produce CycloneDX JSON 1.6 / 1.7 SBOMs during the build, attach **source coordinates** (`repoUrl`, `commitSha`, `branch`, `buildId`) and push them to Pointer.
- **Pointer core**: keeps collecting and organizing public threat intelligence, runs the deterministic component version matching of stage 1, coordinates the code usage analysis of stage 2, presents the impact report in two parts, and governs the alert lifecycle and VEX output.
- **Managed analysis agent**: runs in a controlled company environment (for example through Corgi, internal A2A or an internal agent), reads the authorized source coordinates with read-only access, checks actual usage against the affected functionality and dependency paths that Pointer supplies, and returns structured evidence.

## 1. Two-stage impact analysis and report

The complete impact assessment appears in the same form on the **CVE page**, the **alert page** and the **exported impact report**, clearly split into two parts. The screens use tabs for the two parts and the handling work. Exported reports list them in order:

### Part 1: Version and deployment impact (stage 1, deterministic rules)

- Keeps the rule-based matching of v1 inside the network. It decides whether the components and versions in an SBOM fall within the affected range of an advisory, and distinguishes confirmed match, suspected match, not affected and undetermined.
- **Versions the advisory does not cover (`unlisted is unknown`)**: if an advisory lists only part of the affected range and draws no conclusion on other versions, no alert is opened automatically. The impact report and the SBOM quality report must still mark them clearly as “version range unclear (unknown)”. They must never appear as not affected.
- It also shows direct and indirect dependency paths, production deployment snapshots and the number of affected instances.

### Part 2: Affected functionality and code usage (stage 2, AI and managed agent)

1. **Extracting the affected functionality (AI on public intelligence)**:
   - It reads only public advisories and technical articles, and extracts structured affected functionality (for example a `JSON parser`, a `specific HTTP route`, `affected classes or function symbols` or `required settings`) with links to the original sources.
   - If public intelligence does not state what triggers the vulnerability, it is marked as “not enough information on the affected functionality”, without guessing.
2. **Code usage (managed analysis agent)**:
   - For builds with a confirmed match in stage 1, the agent checks out the `commitSha` of the **source coordinates** for read-only analysis and produces one of five **code usage** results:
     - **Used**: an explicit call or enabling path was found, with file path, line, code snippet and a single evidence chain from the dependency path to the call site.
     - **Possibly used**: reflection, dynamic loading or settings at run time are involved, so static analysis cannot fully rule it out.
     - **No use found**: no use was found in the relevant scope, with the search scope and the reasons for ruling it out.
     - **Undetermined**: no source coordinates are bound, the agent has no access, the language is not supported or the analysis timed out. The reason and a “Retry analysis” action are shown. This is **never treated as not affected**.
     - **In progress**: dispatched to the managed analysis agent and waiting for its report.
3. **Automatic and manual triggers**:
   - **Automatic**: scheduled when stage 1 reports a confirmed match that is running in production and is either Immediate (KEV or CVSS ≥ 9.0) or High (CVSS 7.0–8.9).
   - **Manual**: for medium and low risk (CVSS < 7.0), builds that are not live and earlier failed analyses, authorized members can start or retry the analysis.
4. **Authority over alerts and human confirmation (see [ADR-0011](../../adr/0011-two-stage-impact-and-controlled-code-analysis.md))**:
   - Deterministic rules still decide version matches and notification thresholds in stage 1. A failure of the AI or the managed agent does not affect basic notifications.
   - When stage 2 finds no use, the alert stays and is not silenced automatically. The screen clearly says “No use found (AI finding, awaiting human confirmation)”, and authorized people can accept it in one step with a confirmation record. **Exclude (`exclude`)** turns the alert into `excluded` and outputs `not_affected` in VEX, which requires a complete reviewer, time and reason. **Downgrade (`downgrade`)** keeps the alert open and under watch, and VEX still outputs `affected`. Everything leaves an audit trail.
   - **Managed analysis agent settings (`/code-analysis`, system administrators only)**: `GET/PUT /api/v1/admin/code-analysis` manages the mode (`off`, `webhook`, `corgi`), the endpoint URL, the project and agent names, the dispatch credential (`credentialId`), the separate callback credential (`callbackCredentialId`) and the timeout (`30–7200` seconds). Both are credentials of type `agent` managed in `/integrations`, with at least 32 characters and no whitespace. The agent reports results with the callback credential through `POST /api/v1/internal/analysis-jobs/{id}/result`. Jobs move through `queued → dispatched → running → succeeded | failed | timed_out | cancelled`.
5. **Cache across builds (deduplication)**:
   - Results are reused for the same combination of vulnerability, package coordinates and version, revision of the affected functionality, and source `commitSha` or hash of the relevant files. Consecutive builds therefore do not use agent capacity again. A new analysis can be forced.

### Exporting impact reports and VEX

- The impact report of a single CVE and the details of a single alert can be exported as **Markdown** and **PDF** (printable). They always contain the vulnerability summary and score, part 1 with version and deployment impact, part 2 with the affected functionality and the evidence chain of code usage, and the handling state with approvals.
- The service page and the alert page export service-level **VEX (OpenVEX or CycloneDX VEX JSON)** through `GET /api/v1/services/{id}/vex`. Only items confirmed by a person as “no use found” with exclusion, or confirmed in stage 1 as not affected, output `not_affected`. Husky, SonarQube or compliance audits can import them, so that the same false positive does not come up again in downstream tools.

## 2. CVE scores, four severity levels and immediate handling

The whole site (intelligence lists, overview funnel, alert list, detail pages, daily digest and exported reports) shows the **CVSS score**, the **four severity levels** and the **Immediate mark** in the same way:

| Shown as | Score and condition | Meaning |
| --- | --- | --- |
| **Immediate** | `CVSS ≥ 9.0` or listed in `CISA KEV` (even without a score) | A mark of urgency next to the severity. Sorted first, and triggers an immediate notification |
| **Critical** | `CVSS 9.0 – 10.0` | Shows the score, for example `CVSS 9.8 · Critical` |
| **High** | `CVSS 7.0 – 8.9` | Shows the score, for example `CVSS 7.5 · High` |
| **Medium** | `CVSS 4.0 – 6.9` | Shows the score, for example `CVSS 5.3 · Medium` |
| **Low** | `CVSS 0.1 – 3.9` | Shows the score, for example `CVSS 3.1 · Low` |
| **Unscored** | No valid CVSS score yet (including `null` or `0.0`) | Says that CVSS is unscored instead of leaving a blank |

## 3. Three-layer overview and sidebar navigation

### Three-layer overview (replaces the flat home page)

1. **Single-line system health bar**: when all is well, it is one green line at the top. When something is wrong, it expands into a banner that lists each cause with a link. Failed matching or failed source updates are `critical`. Missing SBOMs, matching in progress, gaps in SBOMs, overdue sources, no source or offline bundle at all, analyses that failed in the last 24 hours and undetermined analyses are `warning`. The most serious one sets the overall state.
2. **Layer 1: risk funnel and score distribution**:
   - The funnel on the left shows, in order: `Major public intelligence` → `Confirmed version matches` → **`Affected functionality in use (used or possibly used)`** → `No use found or awaiting analysis`.
   - The distribution on the right shows counts and shares for `Immediate`, `Critical (9.0+)`, `High (7.0–8.9)`, `Medium (4.0–6.9)`, `Low (0.1–3.9)` and `Unscored`. Clicking any part opens the matching list with its filters. The funnel and the distribution cover all open alerts, including accepted risks. The to-do list leaves out accepted risks.
   - **Acceptance of counts.** Major public intelligence links to `/vulnerabilities?major=true`. Version matches link to `/alerts?state=active`. The next two groups split by `codeUsage`, and both use version matches as the denominator. The denominator for severity is all open alerts. Immediate and severity can overlap. An unscored KEV entry, for example, counts in both rows, while the total of open alerts still grows by only one.
3. **Layer 2: today's actions (2:1 on wide screens)**:
   - The left side always shows the alerts to handle first, in this order: `used and Immediate` → `possibly used, undetermined or in progress, and Immediate` → all other open alerts. Each row shows the CVSS score, the severity, the version match and the code usage.
   - The right side shows one supporting panel by role. The security team sees the ranking of teams by unfixed risk and the risk acceptances that expire within 14 days. Development and operations see the packages to upgrade, with the safe target version, and a ring chart of fix deployment progress.
4. **Layer 3: intelligence updates**: a compact view of the daily public intelligence digest and unconfirmed intel. Further details stay on their own pages.

### DogStack sidebar

- The navigation frame changes from `topbar` to `sidebar` ([DESIGN.md](../../../DESIGN.md)), in line with the sidebars of Whippet and Husky. At `≥1280px` it is expanded by default (`248px`), at `961–1279px` collapsed by default (`68px`), and at `≤960px` it becomes a drawer from the left. The `64px` top bar holds the sidebar toggle, the name of the current page and a shortcut to unread notifications. “More” at the bottom left opens upward with account security and sign-out.

## 4. Active SBOM push from CI/CD (with the Husky plugin)

- A new authorized API for pushing SBOMs from CI/CD (`POST /api/v1/services/{id}/sboms/ingest`) uses **API tokens limited to one service** (bound to `service_id`, with scope `sbom:ingest`). They can be rotated through `/ingest-tokens/{tokenId}/rotate` and revoked, and everything is written to the audit log.
- It accepts CycloneDX JSON 1.6 / 1.7 SBOMs, with **source coordinates** in the request fields or the CycloneDX `metadata`: `repoUrl`, `commitSha` (40 or 64 hexadecimal digits), `branch`, `sourceProvider` (`github|gitlab|gitea|bitbucket|azure_devops|other`), `buildId` and `imageDigest`.
- After a successful push, the build and the SBOM revision are created or updated, version matching in stage 1 starts at once, and code usage analysis in stage 2 is scheduled according to the rules.

### Husky plugin sample and recording fixes (M12–M15)

The extended specification and acceptance are in the [Husky integration specification](../../requirements/husky-spec.md), and the work in batches in the [implementation plan](../../tracking/devlog/husky-implementation-plan.md) (both in Chinese). This section does not count toward the completed scope of V2-01 to V2-10.

- After CI succeeds, the CycloneDX JSON 1.6 / 1.7 SBOM of that build is validated first. If it is missing, cdxgen generates a 1.6 file, covering Spring Boot, Vue/Vite, Node.js and Go. An invalid SBOM, a mismatched source or missing offline dependencies is reported clearly as failed or incomplete. Pointer does all CVE matching.
- The integration settings in the admin area show the Pointer API URL, the service identity and configuration samples in one place. They reuse the SBOM push token of a single service and the CD credential limited to a service and environment, each with its own permissions, rotation, revocation and audit.
- CI reports the build, its SBOM and source coordinates. After CD succeeds, it separately reports the version actually deployed, the environment, the time and the deployment evidence. A successful build, a pending approval or a failed deployment must never overwrite the live state with the target version.
- When complete deployment evidence proves that every affected version has exited, and deterministic matching confirms that the update excludes the vulnerability, a remediation record is added to the production alert automatically. It contains the service and component versions before and after, the commit SHA of the fix, the actual completion time of the deployment, and the build and deployment evidence. The alert becomes “Fixed, pending verification”, and a person verifies and closes it. A fix must not be assumed while a rolling update still has old versions, or when the SBOM is incomplete or the result is undetermined.
- Administrators create services in advance. Each source directory is explicitly bound to a `serviceId` and its own credential, and one repository can upload several services separately. The plugin updates build and deployment information. It never creates services or changes ownership.
- `imageDigest` stays for containers. Build and deployment reports gain `artifactType` and `artifactDigest`. JAR and WAR files, front-end release archives, Node.js release packages and Go executables use the SHA-256 of the file actually delivered. The Git SHA is stored separately. If the artifact identity does not match, that SBOM cannot prove a fix.
- Each service can define its environment names and which of them are production. Versions and vulnerabilities are tracked separately per environment, and an update in a test environment cannot clear a production alert. Each fix keeps its own history and the source of its assessment. If a rollback matches again, tracking resumes and the earlier remediation record is kept.
- Temporary connection errors are retried at most three more times with the same SBOM content and the same `Idempotency-Key` or original deployment identifier. If they persist, the SBOM and the non-secret replay data are kept. Authentication failures and version conflicts are reported directly. A failing plugin does not block the original pipeline.
- The delivery covers Pointer only. `integrations/husky/` provides a CLI and container that work with any CI/CD, the plugin manifest, configuration samples, SBOM generation and validation, the uploader, samples for four development stacks and local end-to-end verification. Husky enables the required capabilities through settings, see [ADR-0013](../../adr/0013-husky-sbom-delivery.md) and the [separate contract checklist](../../requirements/husky-plugin-contract.md). Changes on the Husky side are handled by that project.

### Shareable filter parameters for alerts and assessments

- `/alerts` supports `q`, `state` (open alerts `active` by default, or `all` or any state), `urgency`, `kind`, `severity` (`critical|high|medium|low|unscored`), `codeUsage` (one value or several separated by commas, such as `used,possibly_used` or `not_used,undetermined,pending,unanalyzed`), `mine=1`, `pending=1` and `service`.
- `/assessments` supports `q`, `verdict`, `urgency`, `codeUsage`, `reason`, `service` and `sbom`. `/vulnerabilities` supports `q`, `severity` and `major=true`. `/news` supports `q` and `unconfirmed=1`. `/components` supports `q` and `risk=1`. `/intelligence` supports `q`, `kind` and `vulnerability`. `/deliveries` supports `state` and `channel`.

## Acceptance cases (V2-01 to V2-10)

| No. | Situation | Expected result |
| --- | --- | --- |
| V2-01 | The Husky plugin pushes a CycloneDX 1.6 SBOM with `repoUrl` and `commitSha` using an API token | The build and SBOM are created and keep the source coordinates. A token that tries to reach another service is rejected and audited |
| V2-02 | An advisory reports a CVSS 9.8 vulnerability in the JSON parsing of a package. Payment service 1.4 matches and runs in production | Part 1 shows the confirmed match and the deployment snapshot. The public AI extracts JSON parsing as the affected functionality. The system dispatches the managed agent to check out the `commitSha` of 1.4 |
| V2-03 | The managed agent finds that payment service 1.4 actually calls the affected JSON parsing function | Part 2 shows “Used” with a single evidence chain (dependency path → file and line), and the alert goes to the top of layer 2 in the overview |
| V2-04 | The managed agent finds that logistics service 2.1 contains the package but does not call the JSON parsing | The alert stays open and is not silenced. Part 2 shows “No use found (AI finding, awaiting human confirmation)” with the basis of the search. Development or security can confirm the exclusion in one step, with an audit entry |
| V2-05 | The service has no `repoUrl`/`commitSha`, or the managed agent times out | Part 2 shows “Undetermined” with a clear reason and a “Retry analysis” button. The alert is notified as usual and is never marked as no use found |
| V2-06 | The next build, 1.4.1, pushes an SBOM with the same package and unchanged affected files | Stage 2 hits the analysis cache, reuses the original evidence, notes that it came from the cache and does not call the managed agent again |
| V2-07 | View five items or alerts with CVSS 3.1, 5.3, 7.5 and 9.8 and a KEV entry without a score | They show `Low`, `Medium`, `High`, `Critical` with `Immediate`, and CVSS unscored with `Immediate`. Filters and sorting agree |
| V2-08 | Export the impact report of one CVE (Markdown and PDF) and the OpenVEX JSON of an item confirmed as excluded | The report contains part 1 and the evidence chain of part 2 in full. The VEX follows the standard structure and includes the basis of the human confirmation |
| V2-09 | Security and development roles open the new three-layer overview and check the sidebar at 1440, 1280, 1024, 960 and 390 px | The funnel figures agree with the alert filters. The health line collapses when nothing is wrong. The expanded, collapsed and drawer states and the keyboard focus meet WCAG 2.2 AA |
| V2-10 | An SBOM contains a version that the advisory does not cover (`unlisted is unknown`) | No alert is opened. SBOM quality and the CVE impact report mark it as “version range unclear (unknown)” |
