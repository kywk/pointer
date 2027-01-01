# External interfaces and module contracts

English | [繁體中文](../../architecture/interfaces.md)

This page is the starting point for implementing v1. URLs, field names and the error format are engineering choices, and the implemented endpoints are in [OpenAPI](../../../contracts/openapi.yaml). T01 set up the versioned OpenAPI contract in `contracts/`. Later tasks update the contract, the front-end callers, the Go handlers and the synthetic samples together within their scope. If you change these choices, keep the [approved behavior](../requirements/spec.md).

## General conventions

- The website and integration APIs use HTTPS and the prefix `/api/v1`. JSON fields use camelCase. Times are RFC 3339 strings with a time zone, and schedules also store an IANA time zone. The server assigns identifiers and stores original external identifiers separately.
- The website uses server sessions. Cookies are protected, and changes are checked for their origin and anti-forgery token. Administrative operations need valid proof of MFA. CD uses separate credentials limited to a service and environment, which cannot reach website sessions or other services.
- Lists support `cursor`, `limit` and the filters of each page, and return `items` and `nextCursor`. Authorization is applied before paging and totals are computed. Public intelligence and internal impact are fetched separately.
- Accepted long jobs return HTTP 202, a `jobId` and the place to query it. Job results contain the state, start and completion times, accepted and rejected counts and a failure code that can be disclosed. Querying a job also checks its original scope.
- Writes that may be retried use `Idempotency-Key`, identified by caller, operation, target and request content. The same key with the same content returns the existing result, and with different content returns 409. Deployment events and offline bundles must also match their source identifiers.
- Not signed in returns 401, no permission for the operation 403. Resources of other teams whose existence may not be disclosed and resources that do not exist both return 404. State or version conflicts return 409, oversized requests 413, invalid format or content 422 and rate limits 429. The error body contains `code`, `message`, `requestId` and optional field hints, and must not reveal secrets. `requestId` equals the response header `X-Request-Id` and can be found in the logs. If the wait for the second factor times out, the response is 401 `challenge_expired` and the password must be entered again.
- Errors can also carry a `reason` code and `params`. The `message` stays in Traditional Chinese. Other languages look up their own sentence by `reason` first and then by `code`, fill in `params`, and show the original `message` if there is no translation. Health warnings of the overview carry `code` and `params` in the same way. [server-codes.json](../../../contracts/server-codes.json) lists every code, and every language pack must cover them all.
- Concurrent state changes must carry the version that was read, which is checked in the transaction. Outdated requests to take over, approve or close return a conflict, and the interface asks for a reload.

## List of interfaces

All paths below leave out the shared prefix, except for the health probes. Every write endpoint checks the role, resource scope and state together. The table lists the main operations. For new query parameters and details, the OpenAPI change of the task decides.

| Task | Method and path | Users and results |
| --- | --- | --- |
| T01 | `GET /health/live`, `GET /health/ready` (root path) | Liveness and readiness are separate. Only the necessary state is given. If the database or migration is not ready, readiness returns 503 |
| T01 | `GET /status` | The website confirms that the API is available and its release version. No connection strings or internal topology |
| T02 | `GET /sessions/options` | Binds the CSRF token of the sign-in form to a cookie, and returns the single sign-on and MFA policy |
| T02 | `POST /sessions`, `POST /sessions/mfa`, `DELETE /sessions/current`, `GET /me` | Local sign-in, second factor, sign-out, own identity and available scope |
| T02 | `PUT /me/password`, `PUT /me/totp` | Change your own password or authenticator with the current factors. All sessions end afterwards |
| T02 | `PUT /admin/accounts/{id}/credentials`, `DELETE /admin/accounts/{id}/lock` | System administrators reset the sign-in factors of others and remove sign-in locks |
| T02 | `GET /oidc/start`, `GET /oidc/callback` | Single sign-on. Validates the response, maps it to a local identity and applies the MFA requirement for administrators |
| T02 | `/teams`, `/projects`, `/services`, `/services/{id}/grants` | Query and manage the hierarchy, owning teams and collaboration scope according to permissions |
| T02 | `PUT /teams/{id}`, `/projects/{id}`, `/services/{id}`, and the `/state` of each | Rename, disable and enable again. Requires `version`. Returns 409 while dependent items remain, and `code` states the reason |
| T02 | `POST /projects/{id}/transfer`, `/services/{id}/transfer` | Transfer to another team |
| T02 | `GET /organization/{kind}`, `GET /teams/options` | Items that can be maintained, including disabled ones, and the IDs and names for choosing a team |
| T02 | `/admin/accounts`, `/admin/credentials`, `/admin/audit` | Manage accounts, rotate and revoke credentials, and read audit entries within the authorized scope. Secrets are never shown again |
| T02 | `GET /public/references` | Links to public data sets shared by all company members, without internal impact |
| T02 | `POST /services/{id}/deployment-access` | A separate CD credential checks its service and environment without writing an event. Repeated denials of one credential within an hour are merged into one audit entry with the result `denied×count`. Unknown callers share one entry |
| T03 | `/sources`, `GET /sources/{id}/runs`, `POST /sources/{id}/sync` | All members can see health and update records. System administrators manage schedules and start updates. New sources default to level C, and their URL is fixed after creation |
| T03 | `POST /sources/{id}/trust-reviews`, `GET /trust-reviews`, `PUT /trust-reviews/{id}` | Administrators request a level change, and only security administrators can approve or reject it. After approval, the vulnerabilities of the source are matched again |
| T03 | `GET /documents`, `GET /documents/{id}` | Full-text search of public intelligence, with revisions, score history, advisory ranges and shared original evidence |
| T03 | `GET /jobs/{id}` | Service jobs follow the visible services, source jobs are limited to administrators, and company-wide reassessment to security administrators. Others get 404 |
| T04 | `POST /services/{id}/sboms`, `GET /services/{id}/sboms` | The owning team uploads a CycloneDX file with build identifier and historical mark, and queries all revisions |
| T04 | `GET /sboms/{id}`, `GET /sboms/{id}/components`, `GET /sboms/{id}/components/{component}` | Source, coverage, data gaps, components and shortest dependency paths |
| T04 | `PUT /builds/{id}/retirement` | Team owners or security administrators record or withdraw evidence that a build stopped running, with an audit entry |
| T05 | `GET /assessments`, `GET /assessments/{id}` | Assessments of current SBOMs, with reasons, the advisory revision and score used, dependency paths and earlier assessments. Lists and totals contain only authorized services |
| T05, T07 | `POST /assessments/{id}/reviews`, `POST /assessments/reviews` | Security administrators record a review conclusion and its basis, and get the recalculation job. A batch holds at most 100 items and succeeds or fails as a whole |
| T06 | `POST /services/{id}/deployments/events`, `POST /services/{id}/deployments/snapshots` | CD reports a single change or the complete set of versions of an environment |
| T06 | `POST /services/{id}/deployments/manual`, `GET /services/{id}/deployments`, `GET /services/{id}/deployments/reports` | Register by hand with evidence, and see active versions, counts, conflicts and the report history |
| T07 | `GET /alerts`, `GET /alerts/{id}`, `GET /alerts/{id}/activities`, `GET /alerts/{id}/assignees`, `POST /alerts/{id}/actions` | Query, take over, assign, comment, work on, submit a fix, verify and exclude, with the activity history kept |
| T07 | `POST /alerts/{id}/risk-requests`, `POST /risk-requests/{id}/decisions` | Submit scope, reason and period, and have another authorized person approve or reject |
| T08 | `GET /notifications`, `/notifications/{id}`, `/notifications/status`, `PUT /notifications/{id}/read`, `/notifications/read` | Personal notifications, content, unread count and read state. None of them replaces taking over |
| T08 | `POST /notifications/popups` | Collect browser pop-ups to show. Each is handed out once and contains only public information |
| T08 | `/notification-policies/{scope}/{id}` | Recipient settings of teams, services, security, management and system administrators. A service can override its team or follow it again |
| T08 | `/notification-settings`, `POST /notification-settings/tests` | System administrators set up email, Slack, digest schedules and reminders, and send test messages |
| T08 | `GET /deliveries`, `/deliveries/{id}`, `POST /deliveries/{id}/retry` | System administrators see external deliveries with every attempt, and resend on a single channel |
| T09 | `GET /overview` | Home page arranged by role. Alerts, SBOMs and progress contain only authorized services |
| T09 | `GET /articles`, `GET /vulnerabilities`, `GET /vulnerabilities/{key}` | News, vulnerabilities and the KEV list. Details open by CVE ID or alias. All members see the same content |
| T09 | `/watchlists`, `/watchlists/{id}` | Personal and team watchlists. The `watchlist` parameter filters the two lists above |
| T10 | `GET /vulnerabilities/{key}/impact` | Authorized services that match a vulnerability, with alerts, running versions, affected components and dependency paths |
| T10 | `GET /components`, `GET /components/{id}`, `GET /components/{id}/occurrences` | Components across services, with versions, vulnerabilities and where they are used |
| T10 | `GET /sboms/{id}/dependencies` | Reads the dependency tree level by level, optionally only branches that lead to vulnerabilities |
| T10 | `GET /services/{id}/comparison`, `/comparison/components`, `/comparison/vulnerabilities` | Compares any two SBOMs of one service |
| T10 | `GET /services/{id}/trend`, `GET /projects/{id}` | Vulnerabilities per build, alert changes over eight weeks, and the risk summary of a project |
| T11 | `/admin/ai`, `POST /admin/ai/tests` | System administrators choose a provider, see the processing state and test with a fictional report |
| T11 | `GET /articles/{id}/digest`, `GET /vulnerabilities/{key}/digest` | Summaries of reports and vulnerabilities in Traditional Chinese, with the generating source, citations and fixed versions compiled from advisories |
| T11 | `GET /digests`, `GET /digests/{id}` | Daily digest of public intelligence |
| T12 | `/intelligence/imports`, `GET /intelligence/imports/{id}` | System administrators import offline bundles with a manifest and signature. All members can see results, reasons for rejection and the period covered |
| T12 | `/intelligence/signers` | Security administrators register or revoke trusted signers |
| T13 | `/admin/retention`, `POST /admin/retention/runs` | Both kinds of administrators see retention periods and cleanup results. System administrators change them or clean up at once |
| T13 | `/retention-holds`, `DELETE /retention-holds/{id}` | Security administrators add or remove audit holds on services and builds |
| T13 | `GET /recovery`, `GET /recovery/backups` | System administrators see the backup state and the latest restore |
| T13 | `GET /recovery/deliveries`, `POST /recovery/deliveries/{id}/decisions` | Administrators check old notifications held after a restore, and decide to skip or send them with a reason and evidence |

## Data exchange with high risk

### SBOM import

The website submits a multipart form with `file`, `buildId`, `version`, `historical` and an optional `imageDigest`. The user must be allowed to manage the service, and the file must be a supported CycloneDX JSON. The job result returns the SBOM identifier, the coverage of the five component types and the data gaps. The historical mark is no evidence that the build stopped running.

- **Check before accepting**: a wrong format or version, missing required fields, duplicate identifiers or broken dependency references return 422. More than `SBOM_MAX_BYTES` (20 MiB by default), 50,000 components or 500,000 dependencies return 413. Rejected files leave no record, and the existing SBOM stays in effect.
- **Builds and revisions**: one build identifier always belongs to one version and image digest, and anything else returns 409. The same content returns the existing SBOM. Different content adds a revision, which takes effect only after all components are written. A revision that was sent earlier but finishes later is kept only as history.
- **SBOM in effect**: `GET /services/{id}/sboms?current=true` lists only the current SBOM of each build.
- **Source packages**: rpm, deb and apk use, in order, `upstream` in the package coordinates and the source package properties of Trivy and Syft, including the epoch. If none is available, the gap `missing_source_package` is listed, and matching continues with the existing name.
- **Coverage**: `listed` means listed, `partial` comes with the gaps and counts, and `unknown` means the SBOM did not provide it. By the CycloneDX rules, components that do not appear in `dependencies` have unknown dependencies.

### Matching and assessment

The matching job locks the vulnerability, reads the advisories, SBOMs and reviews of that moment and then writes the assessments. Jobs queued earlier also compute with current data, so both orders of arrival give the same result and an old job cannot overwrite a new assessment.

- **Reruns**: batched matching resets its failure count whenever it makes progress. After using up its attempts, it is queued again after 5, 10, 20 and 40 minutes and then every hour. A separate check every minute adds missing matching jobs for SBOMs.
- **Incomplete advisories**: both CNA and ADP data of a CVE are used. If the state of a version is unknown or cannot be read, the other versions are not treated as unaffected. OSV events are sorted by version before they are paired. When the parsing rules change, the `source.reparse` job reads the saved originals again, without adding revisions or changing news times.
- **Evidence used**: only current revisions of level A and B sources that were not withdrawn. Package coordinates are matched first. CPE is used only when the component in the SBOM has no package coordinates that can be looked up. If only the name matches, or the advisory describes a component of a package ecosystem by CPE alone, the result is at most a suspected match. CPE compares numeric versions only. Versions with letters cannot be compared and also become suspected matches.
- **The same original evidence**: documents that cite the same original advisory form one group and count once, and the others are listed as republished. The same GHSA ID also means the same advisory. If a group disagrees, the most conservative result wins, in the order affected, unknown, conditional, not affected. If the results are equal, the original advisory, the named distribution, the source level and the document number decide which one represents the group. Sources that contradict each other without a shared advisory remain `source_conflict`.
- **Reasons**: `version_in_range` is a confirmed match. `version_fixed` and `version_excluded` are not affected. `source_conflict`, `platform_condition`, `identity_uncertain`, `missing_version`, `missing_release` and `incomparable_version` are suspected matches. `missing_identity`, `not_listed` and `no_dependency_graph` are undetermined. `reviewed` follows the conclusion of the security review.
- **Score and time of notification**: the highest base score of the applicable advisories is used, and CVSS 2 only if there is nothing else. Advisories that clearly exclude this version or only list other packages provide no score. `urgency` is `immediate`, `daily` or `watch` only for confirmed matches.
- **Scope of a review**: the conclusion applies to all builds of the same service with the same component version. A new score does not affect it. If the scope of the advisory changes, a new review is needed. After vulnerability IDs are merged, earlier reviews still apply, and the original ID is kept for tracing. If several cover the same scope, the latest decides.
- **Records**: assessments are never overwritten. When the result or the advisory revision used changes, a new record is added, and the old one shows when and why it ended. Nothing is added when the content is the same.

### Deployment reports

An event consists of `eventId`, `environment`, `observedAt`, `action`, `buildId` and `imageDigest`. The actions are deploy, rollback and remove. A snapshot must contain `snapshotId`, `environment`, `observedAt`, `complete` and `members`. Each member has a build identifier, an image digest and a count that is a non-negative integer. The path decides the service, and the credential decides the source identity.

The example below is a synthetic snapshot. If b14 is affected, the server must keep both versions and the case. It must not close it because b15 is the majority.

```json
{
  "snapshotId": "rollout-08",
  "environment": "production",
  "observedAt": "2026-12-23T02:00:00Z",
  "complete": true,
  "members": [
    {"buildId":"b14","imageDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","count":2},
    {"buildId":"b15","imageDigest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","count":8}
  ]
}
```

Incomplete data, duplicate members, evidence that cannot be linked to an SBOM and contradictory evidence cannot clear a production alert. Manual entries need traceable evidence, the environment and the time of observation. The session decides the operator.

For every report, the server checks permissions, saves the original report and derives the current state of the environment again by time of observation, all in one transaction. The order of arrival does not affect the result.

- **Starting point of the current state**: the complete snapshot with the latest observation time. Earlier reports only stay as history. Without a complete snapshot, the state is `partial` and lists every version ever reported.
- **Changes after the snapshot**: deployments and rollbacks add versions and remove none. Remove events and a count of 0 in a partial list are marked `removal_reported`. They still count as not exited until the next complete snapshot confirms it. Events have no count, so the count of the snapshot is used or shown as not reported.
- **Contradictions**: the state is `unconfirmed`, and all versions involved are kept. `same_time` means different content at the same time, and if the counts differ, neither is used. `manual_cd` means that a complete manual list leaves out a version that CD still reports as running. `image_mismatch` means different images for one build identifier. After a newer complete CD snapshot arrives, that one decides.
- **SBOM gaps**: `no_inventory` has no usable SBOM, and `risks` is null. `digest_mismatch` means that the running image differs from the one registered with the SBOM. `digest_unverified` means that one side has no image digest, so only the build identifier links them.
- **Cost of deriving**: `deployment_fact` records the points in time of each build that still affect the current state, so a single report does not read the whole history. The rules are the same.
- **Withdrawing evidence that a build stopped running**: if the current state shows the build running, its evidence is withdrawn automatically and audited, and it is no longer exempt from warnings. A build that is still running cannot be recorded as stopped, which returns 409 `still_deployed`.
- **Replays and rejections**: the same identifier and content return the existing result, and different content returns 409 `report_conflict`. Duplicate members, or an observation more than five minutes ahead of the server clock, return 422.
- **Production**: environments listed in `PRODUCTION_ENVIRONMENTS` (`production,prod` by default, case-insensitive) count as production.

### Alerts and handling

When an assessment, the deployment state or the evidence that a build stopped running changes, the server checks the alerts of the services involved again in the same transaction, and saves alert changes, activities and pending notifications. The check uses only current data, so repeated or earlier input adds no alert or notification.

- **Opening**: an alert opens only for a confirmed match whose `urgency` is `immediate` or `daily`. In production, each service, environment and vulnerability has one open alert (`production`). Builds that are not in production get a warning per build and vulnerability (`build`). Suspected matches open nothing. Historical versions with evidence that they stopped running cause no warning.
- **Reaching production**: the original warning becomes `promoted` and points to the new production alert, which notifies and is timed again.
- **Affected scope**: each version is marked `affected`, `exited` or `excluded`. New versions in the same case only update the scope. If an affected version is found after a fix was submitted, the case goes back to in progress. `disputed` in `standing` means that the evidence is now disputed, and the alert stays. If the score drops below 7.0, existing alerts still have to be handled until they are closed.
- **Available operations**: `actions` in `GET /alerts/{id}` lists them by role, state and evidence. Writes must carry the current `version`, and a mismatch returns 409, which avoids decisions based on an outdated screen.
- **Closing with a fix**: `verify` requires a submitted fix and an empty `blockers`. The reason codes are `still_affected`, `no_snapshot`, `deployment_conflict`, `no_inventory`, `digest_mismatch`, `suspected`, `not_compared` and `not_listed`. The last means that the SBOM of a running version does not list that type of component, which must not be treated as ruled out. Build warnings are closed with evidence that the build stopped running. Closure keeps the versions and counts of that moment.
- **Closing as not affected**: `exclude` needs an assessment that clearly rules out every version. It is recorded separately from closing with a fix.
- **Rollback**: if it matches again after closure, a new case opens with `predecessor` pointing to the earlier one. The closing time and evidence of the earlier case do not change.
- **Risk acceptance**: the owner of the owning team requests it while the case is in progress or under re-review. For services without a team, a security administrator requests it. The scope must equal all versions affected at present, for at most one year. Another security administrator approves. Approving your own request returns 403 `own_request`.
- **Re-review and expiry**: if the vulnerability enters KEV for the first time, rises to 9.0 or more, or appears in a version outside the approved scope during the approval, the case goes to re-review. If it still matches at expiry, it reopens. If no affected version is left, it becomes pending verification.
- **Notifying again**: `notice` records four events, namely opening, rising risk, changed scope and expiry, and [notification](#notifications-digests-and-delivery) delivers them. Unattended time counts from `waitingSince` and starts again when a case reopens.

### Notifications, digests and delivery

- **Grouping**: immediate notifications of one vulnerability are merged per recipient scope, and another one goes to the security team. The system waits 2 seconds after the last match, 10 seconds at most, so that one round of matching ends up in one notification.
- **Recipients**: a service with its own settings uses them, otherwise those of its owning team. Services without a team go to the security team. Recipients are checked again before delivery. It is skipped if the person was removed from the list, the alert is closed or the channel is disabled.
- **Content outside Pointer**: only the vulnerability ID, severity, whether it is exploited, the score and a sign-in link. Digests and system notifications only ask people to sign in.
- **Opening a notification**: recipients and people who can see any of its alerts can open it. Others get 404. Alert and digest figures are computed with the current permissions of the person who opens it.
- **Unattended reminders**: counted from when the alert started waiting or became critical, whichever is later. By default, the team owner is reminded after 4 hours, security administrators after 24 hours and the management group after 48 hours. If that group is not set, it goes to the security team. Only taking over stops the reminders. Reading does not.
- **Digests**: generated in the configured time zone at the configured time. The daily one lists new high-risk matches, alerts to handle and the latest major intelligence. The weekly one adds the trend of the last eight weeks and risk acceptances that expire within 14 days. Nothing is sent when there are neither alerts to handle nor major intelligence. After an outage, one digest covers the whole period.
- **Latest major intelligence**: a vulnerability is listed when a level A or B source first marks it as exploited or scores it 9.0 or more in the period, regardless of the publication date of the advisory. The first import of a new source lists only advisories published in the period.
- **Delivery states**: `pending`, `sending`, `sent`, `failed`, `unknown` and `skipped`. `sent` means that the other server accepted it, not that it was read. Definite failures are retried after 1, 5, 15, 30 and 60 minutes and then become `failed`.
- **Unknown result**: if the message was handed over without a reply, or the delivery process was interrupted, the state is `unknown` and it is not sent again automatically. Every attempt of an email uses the same Message-ID, so that the receiver can recognize duplicates.
- **Manual resend**: only for `failed`, `unknown` and `skipped`. It resends on that channel only and starts a new round of retries.
- **System notifications**: if a channel fails or its result is unknown, system administrators are notified at most once per hour and channel, only inside Pointer. An overdue source notifies once per outage. Failed matching notifies with `matching`, once until everything has recovered, inside Pointer and on all configured channels.
- **Browser pop-ups**: shown only if the user allowed them and a Pointer page is open. The website queries every 20 seconds. Without permission, nothing is collected, and the notification stays in the notification center.

### Reading intelligence, watchlists and the home page

Public intelligence and internal impact are fetched separately. Vulnerability details contain no company data. The website uses `GET /alerts` and `GET /assessments` to get the impact that the reader may see.

- **Vulnerability summary**: each vulnerability stores its title, highest score, whether it is exploited and whether it is confirmed. They are updated in the same transaction when intelligence is written or the level of a source changes. Only level A and B sources count for the score.
- **Order**: lists are sorted by `notedAt`, newest first. It changes when a vulnerability is first published, confirmed, raised in severity, added to KEV or gains affected products. Text revisions do not change the order. Historical data from the first import of a source uses its original date.
- **Search**: complete CVE IDs are compared directly with IDs and aliases. Common IDs such as CVE and GHSA ignore case, while other aliases in mixed case must be entered as written. Other text is compared with the advisory content and the names or coordinates of affected packages.
- **Severity**: a filter value means that level or higher. The thresholds are 0.1, 4.0, 7.0 and 9.0.
- **Unconfirmed intel**: a report from a level C source is listed when no level A or B source backs any CVE it mentions. If it mentions no CVE, its title must refer to an ongoing attack. It is cleared automatically when a formal advisory arrives.
- **Early warnings**: when the title of an unconfirmed report refers to an ongoing attack, the security team is notified with `warning`, at most once per hour. Only reports from the last three days are processed, and no assessment or alert is created.
- **Watchlists**: conditions can be `product`, `package`, `vendor`, `keyword`, `category` and `vulnerability`, and matching any of them is enough. The minimum severity limits the result separately, and exploited vulnerabilities always stay. Team owners maintain team lists, which all members can read. Others get 404.
- **Watch notifications**: checked every 5 minutes and sent with `watch`, only inside Pointer. New intelligence within an hour after sending is merged into the next one. A vulnerability already notified is notified again only when it rises to a higher level or enters KEV.
- **Home page**: security administrators see critical and exploited alerts of the whole company, unfixed counts per team, risk acceptances about to expire and the state of the sources. Other members see the to-dos of their services, related intelligence, components to upgrade, fix progress and SBOM completeness.
- **Matching state**: `comparison` of services, projects and the home page is `missing` (no SBOM), `pending` (matching), `failed` (matching failed) or `done`. `assessed` is true only when it is `done`. If matching of an advisory fails, it is not known which services are involved, so every service with an SBOM is marked `failed`.
- **Components to upgrade**: compiled from open alerts. `target` is the earliest version that fixes every vulnerability with a known fix, and `unfixed` is the number of vulnerabilities without a fixed version.

### Service impact, SBOM comparison and components

Every query is first limited to the services the reader may see, and then counted and sorted. Collaborating teams can see the project name of an authorized service, but the service and alert counts of the project include only what they are authorized for.

- **Vulnerability impact**: lists services that match now or had a case before, with those that have open production alerts first. Services with closed cases stay listed, so that the evidence of the fix can be found. `verdict` `none` of a running version means that its SBOM was matched without a hit. `unknown` means that there is no usable result, which must not be taken as safe.
- **Dependency path**: `path` is one shortest path from the application, and `parents` the number of direct parents. If the SBOM has no dependency relations, `path` is null and the screen says that dependency data is insufficient.
- **SBOM comparison**: `from` and `to` can be any two SBOMs of one service. They need not be adjacent or in order of age. Components are matched by package identity, so an upgrade is listed as `changed` and not as a removal and an addition.
- **Differences in vulnerabilities**: `fixed` means that the baseline matched and the target was matched without a hit. If the target does not list that type of component or was not matched yet, the result is `unclear`. The same applies in reverse.
- **Fixes and deployment are separate**: `fixed` only describes the SBOM. `running` lists builds still affected in production, and `unproven` lists builds whose SBOM is not sufficient. Only if both are empty and the environment is `confirmed` can you say that the latest complete snapshot has no affected version. A person still has to verify and close the alert.
- **Replaced SBOMs**: `judged` is `frozen`, which means that the assessment stopped when the SBOM was replaced and no longer follows new intelligence.
- **Trend**: the 12 most recent builds are all assessed with current intelligence and can be compared directly. Newly published vulnerabilities therefore also count for old builds.
- **Components**: cover the current SBOMs of all builds, including builds that are no longer deployed. `production` separately shows the number of services running it in production.
- **Order and paging**: the lists above, `/projects` and `/services` are sorted by name or risk, and `nextCursor` is a position and not an ID. If data changes while paging, items can repeat or be skipped.

### AI assistant

- **What is sent**: the kind of task, the CVE ID or date, and for each public document its number, category, whether it was reviewed, publication date, title, body, related CVEs, score and the fixed versions listed in the advisory. Source names are not sent, because administrators choose them. Requests carry no tools and do not contain the address of Pointer.
- **Selection**: the daily public intelligence, reports of the last 7 days, critical or exploited vulnerabilities that drew attention in the last 7 days, and vulnerabilities mentioned by reports. If one report mentions more than 5 vulnerabilities, they are not summarized one by one. Selection uses only public data, and readers cannot request a subject, so that the topics sent do not reveal which products the company cares about.
- **Volume and retries**: at most 4 items wait at the same time. The same vulnerability has an interval of at least 6 hours and is not sent again if its text is unchanged. Each failed item is tried again after 6 hours, at most three times. Changing the settings resets the count.
- **Conditions for accepting a reply**: only fixed fields are read. The title and summary must contain Chinese and cite documents that were sent. If the summary contains a version number, CVE or URL that is not in the cited documents, the whole item is rejected. If a recommendation does, that entry is dropped. Complete version numbers or IDs are compared, only with the documents cited by that passage. Unknown categories become `null`, and the screen shows “Unknown”.
- **Fixed versions**: `fixes` is compiled by rules from reviewed advisories and never from what the AI says. An empty array means unknown.
- **State**: `failed` or `waiting` can still come with an earlier `digest`. `outdated` means that the sources changed after it was written.
- **OpenAI-compatible API**: calls `{endpoint}/chat/completions`. If the provider does not support `response_format`, an ordinary request is sent instead.
- **Corgi**: looks up the publishing target of the project with the Workspace API key, sends a single `data` part `{"text": "…"}` over A2A 1.0 HTTP+JSON and then queries the task until it ends. The agent must return the JSON object described in the instruction as its artifact, or wrap it in `{"text": "…"}`. Retries use the same `messageId`, and once a task number exists, they only query. Agent Card signatures and execution receipts are not verified at present, so the trust boundary is the configured HTTPS gateway.
- **Separate from internal assessment**: the AI has its own processing lane and tables. Matching, alerts and notifications do not read AI output.

### Offline bundles

`pointer-cli` and the server share the same collection and parsing code. A bundle holds the original documents of each source, which are parsed inside the network, so direct, proxy and offline modes lead to the same revisions and assessments. For the steps, see the [deployment manual](../../../deploy/README.md#update-intelligence-in-an-isolated-environment), and for signing [ADR 0010](../../adr/0010-bundle-signing-and-key-custody.md).

- **File**: a single ZIP. `manifest.json` is the manifest, `manifest.sig` is the Ed25519 signature over its raw bytes, and each source has one file `NN-<kind>.jsonl`. `format` in the manifest is currently `pointer-bundle/1`, and a newer format is rejected inside the network.
- **Version**: each state directory is one series, and every successful bundle adds one. An incremental bundle contains only documents changed since its base version. It is accepted only if the present version is not below the base and is below the bundle version. Switching to another series requires a full bundle, and the covered date of no source may go back.
- **Import**: the request body is the file, its name goes in the `name` parameter, and `BUNDLE_MAX_BYTES` sets the limit. After a background job has verified all content, it updates every source in one transaction. Meanwhile, readers and matching only see the old data.
- **Repeated import**: the same bundle reports `repeated`, updates nothing and sends no notification. The same identifier with different content is rejected.
- **Sources**: matched with existing sources by kind and URL, keeping their trust level. Unknown sources are created as level C and disabled. If a source is being updated online, the bundle is rejected so that the two ways of updating do not overwrite each other.
- **Gaps in a source**: `gap` is the period that the change log no longer contains. Importing a bundle that covers its start removes it. If the bundle itself starts later than the local covered date, the gap in between is not detected at present.
- **Dates**: `importedAt` is the time of import, `coveredTo` the date the data covers and `collectedAt` when the connected host finished reading. If the last is more than seven days old, the source is marked as overdue.

| `errorCode` | Reason |
| --- | --- |
| `untrusted_signer`, `invalid_signature` | The signer is not registered or was revoked, or the signature does not match |
| `bundle_format`, `bundle_unsupported`, `bundle_damaged` | Not a bundle, a newer format, or content that does not match the manifest |
| `missing_base`, `bundle_outdated`, `source_outdated` | The base version is missing, the version goes back, or the covered date of a source goes back |
| `bundle_conflict`, `source_online`, `source_name_taken` | Same identifier with different content, a source that is updated online, or a name already used by another source |

`detail` adds the present version `present`, the required `base` or the sources involved, and the website uses it to explain how to fix the problem.

### Reconciling deliveries after a restore

`pointer recover [--stopped-at <time>]` first confirms that the master key can decrypt every ciphertext, then checks pending notifications and finally prints a JSON result. The database identity consists of the cluster identifier and the database number. If it differs from the record, the database is treated as a restored copy. The Worker also checks this at startup, so pending notifications are isolated even if the command was not run.

- **Order of decisions**: expired ones become `skipped`. Those scheduled after `--stopped-at` go back to `pending`. All others become `held` and wait for a person.
- **Notifications created after the restore**: if the event happened before the restore and it cannot be proven that the original system did not send it, it also becomes `held`. Notifications inside Pointer are created as usual.
- **Human decision**: the request must carry `version`, `reason` and `evidence`. If you choose to send, the alert and the recipient settings are still checked again before delivery.
