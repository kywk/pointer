# Pointer, the frontline security intelligence hub

English | [繁體中文](../../GLOSSARY.md)

Pointer continuously collects public threat intelligence and compares it with the software components that each company service uses, so that teams can tell which vulnerabilities to handle first.

## Intelligence and vulnerabilities

**Threat intel**\
Public information about security threats, such as reports of attacks, vendor advisories and vulnerability records. Several items of intel can describe the same **vulnerability**.\
_Avoid_: alert, notification

**Vulnerability**\
A weakness in software that can endanger security. One vulnerability can affect several **components** or versions.\
_Avoid_: vulnerability news, CVE ID

**CVE ID**\
The identifier that the [CVE Program](https://www.cve.org/Resources/Media/Archives/OldWebsite/cve/identifiers/index.html) assigns to a specific **vulnerability**, so that different sources can refer to it.\
_Avoid_: advisory number, notification number

**Severity (CVSS)**\
How serious a **vulnerability** is, as a [CVSS](https://www.first.org/cvss/v4.0/specification-document) score and one of four levels: Low (0.1–3.9), Medium (4.0–6.9), High (7.0–8.9) and Critical (9.0–10.0). The score alone does not say which company **services** use an affected version. It is also calculated separately from the threshold for **immediate** handling.\
_Avoid_: likelihood of attack, company risk score, major

**Affected functionality**\
The modules, interfaces, symbols or settings that must be in use to actually trigger a **vulnerability**, such as a specific parser or network endpoint.\
_Avoid_: affected package, affected version

**Known exploited vulnerabilities (KEV)**\
The [catalog compiled by CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of **vulnerabilities** with recorded exploitation. An entry does not mean that the company was attacked.\
_Avoid_: list of high-scoring vulnerabilities, record of company intrusions

**Unconfirmed intel**\
**Threat intel** that has been reported publicly, while a vendor advisory or other reliable data is still needed to settle the affected components and versions. At this point there is no basis for saying that a company service is affected.\
_Avoid_: suspected match, confirmed match

**Early warning**\
A message that draws the security team's attention to **unconfirmed intel** when the affected services cannot be named yet.\
_Avoid_: build warning, production alert

**Watchlist**\
The set of conditions under which a person or team subscribes to **threat intel**. It covers products, packages, vendors, keywords, technology categories, **CVE IDs** and a minimum severity. A match only means that the content relates to a topic the reader follows.\
_Avoid_: company software inventory, confirmed match

**Intel freshness**\
How up to date the **threat intel** is. The latest attempt to collect can be later than the latest successful update, and the time of an offline import can be later than the date the data covers.\
_Avoid_: time of the latest attempt, publication date of a vulnerability

**Trust level**\
Whether **threat intel** from a source may serve as formal evidence for an assessment. The level describes what the evidence may be used for and is separate from **severity**.\
_Avoid_: severity, notification threshold

**Original advisory**\
The source document that first gave a score or affected range for a specific **vulnerability**. When several databases republish the same advisory, it remains one piece of evidence.\
_Avoid_: republished report, independent corroboration

**Offline bundle**\
A collection of public data that updates **threat intel** in an isolated environment. It names its sources, the period covered and its data version. A full bundle covers all data in the stated scope. An incremental bundle contains only the changes since a base version.\
_Avoid_: SBOM, company inventory, database backup

**Signer**\
The connected host or person that holds the private key and signs **offline bundles**. The system accepts a bundle only after a security administrator has registered the public key of its signer. This trust only proves where the file came from. It does not change the **trust level** of the sources inside.\
_Avoid_: trust level, TLS certificate

## Changes to the organization

**Transfer**\
Changing the owning team of a **service**, or the team that a project belongs to. Permissions follow the new team at once, and alerts and history are kept. Transferring a project does not move its services.\
_Avoid_: collaboration grant, copying a service

**Disable**\
Making a team, project or **service** stop accepting new data and disappear from ordinary lists. All history and audit entries are kept, and it can be enabled again.\
_Avoid_: delete, evidence that it stopped running

## Retention and recovery

**Audit hold**\
An exception set by a security administrator for an investigation or audit, which keeps the data of a **service** or build beyond its retention period.\
_Avoid_: backup, archive

**Held notification**\
A delivery for which, after a restore, it cannot be proven whether the original system already sent it. A system administrator records the evidence and decides to send or skip it.\
_Avoid_: failed delivery, unknown result

## Service ownership and inventory

**Project**\
A group of **services** managed by a team. A shop project can contain an order service and a payment service.\
_Avoid_: single service, build

**Service**\
A unit of software for which the company needs to identify the impact of **vulnerabilities** separately, such as a payment microservice. One **project** can contain several services.\
_Avoid_: project, package

**Owning team**\
The team that handles the **alerts** of a **service**, arranges fixes and requests risk acceptance.\
_Avoid_: collaborating team, notification recipient

**Collaborating team**\
A team with an additional grant to work on a specific **service**. Collaboration does not change the **owning team** of the service.\
_Avoid_: owning team

**Component**\
Software that makes up a **service**, including its dependencies, such as a container base image, a Java runtime, Spring Boot, Vue or another third-party package.\
_Avoid_: third-party package (covers only some components)

**Direct dependency**\
A package that a **service** declares itself, such as the Spring Boot starter in a payment service.\
_Avoid_: all dependencies

**Indirect dependency**\
A package pulled in by another dependency, such as the logging library that a **direct dependency** needs.\
_Avoid_: unused package

**Dependency path**\
The chain from a **service** through one or more dependencies to a specific **component**. Several paths can lead to the same component.\
_Avoid_: execution path, attack path

**Software bill of materials (SBOM)**\
A [list](https://www.cisa.gov/sites/default/files/2024-07/SBOM%20FAQ%202024.pdf#page=4) of the **components** in a specific software version, with their versions and dependencies.\
_Avoid_: software report, BOM table

**Build**\
The version of a **service** produced by one build. A service can have several builds at the same time, and some of them may never go live.\
_Avoid_: live version, production version

**Deployment artifact**\
The software that a **build** actually delivers for deployment, such as a container image, an application archive, a front-end release archive or an executable. Different builds of the same source can produce different artifacts.\
_Avoid_: source code, commit hash

**Source coordinates**\
The repository address, branch and commit hash of the code behind a specific **build**. They make sure that the analyzed code matches the **SBOM**.\
_Avoid_: latest main branch, project URL

**Deployment evidence**\
A record that shows which **build** of which **service** is in effect in a specific environment. A successful build or an **SBOM** alone does not prove that the version is live.\
_Avoid_: latest build, latest SBOM

**Active deployed version**\
A **build** that is still running in a specific environment according to **deployment evidence**. During a rolling update, one **service** can have several active deployed versions.\
_Avoid_: last deployed version, latest build

**Deployment event**\
A record of one deployment, rollback or removal of a **service** in a specific environment. An event usually covers only that change.\
_Avoid_: deployment snapshot

**Deployment snapshot**\
A complete record, at one point in time, of all **active deployed versions** of a **service** in a given environment and the number of instances of each.\
_Avoid_: deployment event, latest live version

## Matching and assessment

**Confirmed match**\
The **components** and versions in the **SBOM** of a **service** fall within the affected range stated in the advisory of a **vulnerability**. A match alone does not show that the service was attacked.\
_Avoid_: compromised, suspected match

**Suspected match**\
Existing clues point to a **component** that a **vulnerability** may affect, but there is not enough evidence to confirm its identity or version.\
_Avoid_: confirmed match, unconfirmed intel

**Not affected**\
Clear evidence rules out that a **vulnerability** affects a given version of a **service**. The conclusion only applies to what the evidence covers.\
_Avoid_: no data found, undetermined

**Undetermined**\
The data needed for matching is missing. For example, the **SBOM** does not list the operating system packages of the base image, or the advisory does not cover that version.\
_Avoid_: not affected, no vulnerabilities

**Code usage**\
The conclusion on whether a **build** with a **confirmed match** actually uses the **affected functionality**, reached by the **managed analysis agent** after inspecting the corresponding **source coordinates**. It is one of used, possibly used, no use found, undetermined or in progress.\
_Avoid_: version match, automatic closure

**Managed analysis agent**\
An analysis agent that runs in a controlled company environment with read-only access to authorized **source coordinates**. It produces verifiable **code usage** results and evidence.\
_Avoid_: model that summarizes public intel, automatic patch bot

**Impact report**\
A structured assessment in two parts for a single **vulnerability** or **alert**. The first part covers versions and deployments. The second covers the **affected functionality**, **code usage** and the full chain of evidence.\
_Avoid_: SBOM report, news summary

## Notification and handling

**Alert**\
A **confirmed match** that needs continued tracking, with the affected **service**, the **vulnerability** and the progress of the work. One alert can lead to several **notifications**.\
_Avoid_: notification, news

**Notification**\
A message that tells the people concerned about a **vulnerability**, its possible impact or progress. One notification can go out through several channels.\
_Avoid_: alert, confirmed match

**Read**\
The personal state that one recipient has read a **notification**. It is independent of the other recipients and of the team's progress.\
_Avoid_: acknowledged

**Acknowledged**\
The state in which a team member has formally taken over an **alert**.\
_Avoid_: read, confirmed match, fixed

**Attempt**\
One operation that sends a **notification** through a specific channel. The first delivery, retries after failures and manual resends can all belong to the same notification.\
_Avoid_: read, acknowledged

**Reminder**\
A message to the lead or management when nobody has taken over a critical **alert** within the set time. It can still be needed after the original message was delivered.\
_Avoid_: delivery retry, rise in severity

**Build warning**\
A **notification** about a **build** with a **confirmed match**, asking the development team to check that version.\
_Avoid_: production alert

**Production alert**\
An **alert** tracked for the production environment when **deployment evidence** shows that a version with a **confirmed match** is in use there.\
_Avoid_: build warning, compromised

**Remediation record**\
A record for a **production alert** of the service and component versions before and after the fix, the time the fix took effect, and the **deployment evidence** and **SBOM** that support the conclusion.\
_Avoid_: notification, closure record

**Fixed, pending verification**\
The state of an **alert** whose team has reported a fix, or whose fix is proven by complete **deployment evidence** and version matching, but which a person must still verify before it is closed.\
_Avoid_: closed, acknowledged

**Risk acceptance**\
A decision, approved by a security administrator, to tolerate a known risk within a stated scope and period. The original **confirmed match** still stands.\
_Avoid_: fixed, not affected

## Names in the English interface

The interface uses these names when it is set to English. The handling times are Immediate, Daily digest and Watch, in that order. For common buttons and fields, the DESIGN.md of DogStack decides the wording.

| Chinese term | English |
|---|---|
| 威脅情資 | Threat intel |
| 漏洞 | Vulnerability |
| 漏洞嚴重度（CVSS） | Severity: Critical, High, Medium, Low |
| 受影響功能面 | Affected functionality |
| 已知遭利用漏洞清單（KEV） | Known exploited (KEV) |
| 待確認情資 | Unconfirmed intel |
| 情資預警 | Early warning |
| 關注清單（Watchlist） | Watchlist |
| 來源信任等級 | Trust level |
| 原始公告 | Original advisory |
| 離線情資包 | Offline bundle |
| 情資包簽署者 | Signer |
| 移轉 | Transfer |
| 停用 | Disable |
| 稽核保留 | Audit hold |
| 待確認派送 | Held notification |
| 主要負責團隊 | Owning team |
| 協作團隊 | Collaborating team |
| 軟體元件 | Component |
| 直接相依套件 | Direct dependency |
| 間接相依套件 | Indirect dependency |
| 相依路徑 | Dependency path |
| 軟體物料清單（SBOM） | SBOM |
| 建置版本 | Build |
| 部署產物 | Deployment artifact |
| 原始碼座標 | Source coordinates |
| 部署證據 | Deployment evidence |
| 部署快照（Deployment Snapshot） | Deployment snapshot |
| 確認命中 | Confirmed match |
| 疑似命中 | Suspected match |
| 確認不受影響 | Not affected |
| 無法判定 | Undetermined |
| 程式碼使用判定 | Code usage: Used, Possibly used, No use found |
| 受控分析代理 | Managed analysis agent |
| 告警 | Alert |
| 通報 | Notification |
| 告警已確認 | Acknowledged |
| 派送嘗試 | Attempt |
| 升級通報 | Reminder |
| 建置版本預警 | Build warning |
| 正式環境告警 | Production alert |
| 修復紀錄 | Remediation record |
| 已修復，待驗證 | Fixed, pending verification |
| 接受風險 | Risk acceptance |
