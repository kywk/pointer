import type { Account, Named, Page } from './session'
import type { Activity, AlertDetail, AlertItem } from './alert'
import type { Assessment, AssessmentDetail } from './assessment'
import type { CodeUsageAssessment, SurfaceStatus } from './codeUsage'
import type { Classification } from './environment'
import type { Environment } from './deployment'
import type { Dependency, Impact, Occurrence, Project, Service, Software, SoftwareDetail } from './exposure'
import type { AiSettings, DailyDigest, DigestStatus, PublicDigest } from './digest'
import type { Component, Sbom } from './inventory'
import type { Delivery, DeliveryDetail, Policy, PolicyDetail, Received, Settings } from './notification'
import type { OrganizationItem } from './organization'
import type { Article, Overview, Vulnerability, VulnerabilityDetail, Watchlist } from './reading'
import type { Recovery, Retention } from './recovery'
import type { Source } from './SourcePage.vue'

const STORAGE_KEY = 'pointer.demo.identity'

type DemoAccount = Account & { email: string; enabled: boolean; locked: boolean; oidc: boolean; totpEnrolled: boolean; version: number }

const DEMO_ACCOUNTS: Record<string, DemoAccount> = {
  'alex.admin': {
    id: 1,
    name: 'Alex Chen (System Admin)',
    email: 'alex.admin@example.internal',
    roles: ['system_admin'],
    memberships: [{ teamId: 1, role: 'team_owner' }],
    enabled: true,
    locked: false,
    oidc: false,
    totpEnrolled: true,
    version: 1,
  },
  'claire.sec': {
    id: 2,
    name: 'Claire Lin (Security Admin)',
    email: 'claire.sec@example.internal',
    roles: ['security_admin'],
    memberships: [],
    enabled: true,
    locked: false,
    oidc: false,
    totpEnrolled: true,
    version: 1,
  },
  'mei.owner': {
    id: 3,
    name: 'Mei Wu (Team Owner)',
    email: 'mei.owner@example.internal',
    roles: [],
    memberships: [
      { teamId: 1, role: 'team_owner' },
      { teamId: 2, role: 'team_owner' },
    ],
    enabled: true,
    locked: false,
    oidc: false,
    totpEnrolled: false,
    version: 1,
  },
  'ken.dev': {
    id: 4,
    name: 'Ken Huang (Developer)',
    email: 'ken.dev@example.internal',
    roles: [],
    memberships: [{ teamId: 1, role: 'developer' }],
    enabled: true,
    locked: false,
    oidc: false,
    totpEnrolled: false,
    version: 1,
  },
  'pat.viewer': {
    id: 5,
    name: 'Pat Chou (Viewer)',
    email: 'pat.viewer@example.internal',
    roles: [],
    memberships: [{ teamId: 1, role: 'viewer' }],
    enabled: true,
    locked: false,
    oidc: false,
    totpEnrolled: false,
    version: 1,
  },
}

const ROLE_TO_KEY: Record<string, string> = {
  system_admin: 'alex.admin',
  security_admin: 'claire.sec',
  team_owner: 'mei.owner',
  developer: 'ken.dev',
  viewer: 'pat.viewer',
}

const now = Date.now()
const hoursAgo = (h: number) => new Date(now - h * 3600000).toISOString()
const daysAgo = (d: number) => new Date(now - d * 86400000).toISOString()
const daysFromNow = (d: number) => new Date(now + d * 86400000).toISOString()

const TEAMS: Named[] = [
  { id: 1, name: 'Payments Team' },
  { id: 2, name: 'Core Commerce Team' },
]

const PROJECTS: Project[] = [
  {
    id: 1,
    name: 'core-commerce',
    version: 1,
    teamId: 1,
    team: TEAMS[0]!,
    services: 3,
    alerts: { immediate: 2, other: 2 },
    comparison: 'done',
  },
  {
    id: 2,
    name: 'finance-platform',
    version: 1,
    teamId: 2,
    team: TEAMS[1]!,
    services: 1,
    alerts: { immediate: 1, other: 0 },
    comparison: 'done',
  },
]

const SERVICES: Service[] = [
  {
    id: 1,
    name: 'payment-gateway',
    projectId: 1,
    ownerId: 3,
    version: 1,
    canManage: true,
    canDeploy: true,
    canWork: true,
    project: { id: 1, name: 'core-commerce' },
    team: TEAMS[0]!,
    alerts: { immediate: 1, other: 1 },
    assessed: true,
    comparison: 'done',
    running: ['prod-tw-1'],
  },
  {
    id: 2,
    name: 'checkout-api',
    projectId: 1,
    ownerId: 3,
    version: 1,
    canManage: true,
    canDeploy: true,
    canWork: true,
    project: { id: 1, name: 'core-commerce' },
    team: TEAMS[0]!,
    alerts: { immediate: 1, other: 0 },
    assessed: true,
    comparison: 'done',
    running: ['prod-tw-1'],
  },
  {
    id: 3,
    name: 'billing-portal',
    projectId: 1,
    ownerId: 4,
    version: 1,
    canManage: false,
    canDeploy: false,
    canWork: true,
    project: { id: 1, name: 'core-commerce' },
    team: TEAMS[0]!,
    alerts: { immediate: 0, other: 1 },
    assessed: true,
    comparison: 'done',
    running: ['prod-tw-1'],
  },
  {
    id: 4,
    name: 'ledger-worker',
    projectId: 2,
    ownerId: 3,
    version: 1,
    canManage: true,
    canDeploy: true,
    canWork: true,
    project: { id: 2, name: 'finance-platform' },
    team: TEAMS[1]!,
    alerts: { immediate: 1, other: 0 },
    assessed: true,
    comparison: 'done',
    running: ['prod-sg-2'],
  },
]

const VULNERABILITIES: Vulnerability[] = [
  {
    id: 1,
    key: 'CVE-2026-21408',
    title: 'acme/tls-parser out-of-bounds read in ParseClientHello()',
    score: 9.8,
    kev: true,
    confirmed: true,
    withdrawn: false,
    publishedAt: daysAgo(3),
    updatedAt: hoursAgo(4),
    notedAt: hoursAgo(4),
    products: ['github.com/acme/tls-parser'],
    articles: 2,
  },
  {
    id: 2,
    key: 'CVE-2026-19832',
    title: 'example/auth-sdk session token validation bypass under proxy headers',
    score: 8.6,
    kev: true,
    confirmed: true,
    withdrawn: false,
    publishedAt: daysAgo(5),
    updatedAt: hoursAgo(12),
    notedAt: hoursAgo(12),
    products: ['github.com/example/auth-sdk'],
    articles: 1,
  },
  {
    id: 3,
    key: 'CVE-2026-17504',
    title: 'acme/xml-bridge external entity expansion in strict parser mode',
    score: 9.1,
    kev: false,
    confirmed: true,
    withdrawn: false,
    publishedAt: daysAgo(6),
    updatedAt: daysAgo(1),
    notedAt: daysAgo(1),
    products: ['github.com/acme/xml-bridge'],
    articles: 1,
  },
  {
    id: 4,
    key: 'CVE-2026-14210',
    title: 'json-schema-validator prototype pollution in nested ref resolver',
    score: 7.5,
    kev: false,
    confirmed: true,
    withdrawn: false,
    publishedAt: daysAgo(9),
    updatedAt: daysAgo(2),
    notedAt: daysAgo(2),
    products: ['json-schema-validator'],
    articles: 0,
  },
  {
    id: 5,
    key: 'CVE-2026-11049',
    title: 'report-renderer template escaping edge case in CSV export',
    score: 5.3,
    kev: false,
    confirmed: true,
    withdrawn: false,
    publishedAt: daysAgo(12),
    updatedAt: daysAgo(4),
    notedAt: daysAgo(4),
    products: ['report-renderer'],
    articles: 0,
  },
]

const SOFTWARE: Software[] = [
  { id: 1, name: 'tls-parser', package: 'github.com/acme/tls-parser', services: 1, versions: 1, sample: ['v1.4.2'], confirmed: 1, suspected: 0, score: 9.8, kev: true },
  { id: 2, name: 'auth-sdk', package: 'github.com/example/auth-sdk', services: 2, versions: 1, sample: ['v2.1.0'], confirmed: 1, suspected: 0, score: 8.6, kev: true },
]

const SURFACES: Record<string, SurfaceStatus> = {
  'CVE-2026-21408': {
    state: 'done',
    outdated: false,
    items: [
      {
        id: 101,
        packageKey: 'pkg:golang/github.com/acme/tls-parser',
        revision: 2,
        status: 'ready',
        summary: 'ParseClientHello() reads past extension slice boundary when malformed ALPN length is provided during TLS handshake.',
        affectedModules: ['tls/handshake', 'tls/extensions'],
        affectedSymbols: ['ParseClientHello', 'decodeALPNExtension'],
        requiredConditions: 'Service accepts raw TLS ClientHello packets or invokes ParseClientHello() directly.',
        citations: [
          {
            documentId: 201,
            revisionId: 1,
            number: 1,
            title: 'NVD Advisory for CVE-2026-21408',
            url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-21408',
            source: 'NVD',
            trust: 'A',
          },
        ],
        provider: 'corgi',
        generator: 'pointer-surface-v2',
        confidence: 0.94,
        generatedAt: hoursAgo(3),
      },
    ],
  },
  'CVE-2026-19832': {
    state: 'done',
    outdated: false,
    items: [
      {
        id: 102,
        packageKey: 'pkg:golang/github.com/example/auth-sdk',
        revision: 1,
        status: 'ready',
        summary: 'VerifyForwardedSession() trusts unsigned X-Forwarded-User when middleware fallback flag is enabled.',
        affectedModules: ['middleware/session'],
        affectedSymbols: ['VerifyForwardedSession'],
        requiredConditions: 'TrustForwardedHeader option is set to true in router initialization.',
        citations: [
          {
            documentId: 202,
            revisionId: 1,
            number: 1,
            title: 'OSV Advisory GHSA-demo-19832',
            url: 'https://osv.dev/vulnerability/CVE-2026-19832',
            source: 'OSV',
            trust: 'A',
          },
        ],
        provider: 'corgi',
        generator: 'pointer-surface-v2',
        confidence: 0.86,
        generatedAt: hoursAgo(10),
      },
    ],
  },
}

const CODE_USAGE_BY_ASSESSMENT: Record<number, CodeUsageAssessment> = {
  101: {
    id: 1,
    assessmentId: 101,
    verdict: 'used',
    confidence: 0.94,
    surfaceRevision: 2,
    surface: SURFACES['CVE-2026-21408']!.items[0]!,
    source: {
      repoUrl: 'https://git.example.internal/core-commerce/payment-gateway',
      commitSha: '9f4c2a1d8e3b7a05c11044ff29ab8011',
      branch: 'main',
      sourceProvider: 'gitlab',
    },
    evidenceChain: [
      {
        dependencyPath: [
          { id: 1, name: 'payment-gateway', version: 'v2.8.0' },
          { id: 2, name: 'auth-sdk', version: 'v2.1.0' },
          { id: 3, name: 'tls-parser', version: 'v1.4.2' },
        ],
        callSites: [
          {
            file: 'internal/tls/handshake.go',
            line: 142,
            column: 18,
            symbol: 'tls.ParseClientHello',
            snippet: 'hello, err := tlsparser.ParseClientHello(rawHeaderBytes)',
            kind: 'direct_call',
          },
        ],
      },
    ],
    searchScope: 'internal/tls/**/*.go (excluding *_test.go)',
    failureReason: '',
    sourceHash: 'sha256:demo-101',
    cachedFromId: null,
    triggerKind: 'auto',
    triggeredBy: null,
    reviewedBy: null,
    reviewedAt: null,
    reviewConclusion: null,
    reviewAction: null,
    reviewNote: null,
    createdAt: hoursAgo(3),
    updatedAt: hoursAgo(3),
  },
  102: {
    id: 2,
    assessmentId: 102,
    verdict: 'possibly_used',
    confidence: 0.76,
    surfaceRevision: 1,
    surface: SURFACES['CVE-2026-19832']!.items[0]!,
    source: {
      repoUrl: 'https://git.example.internal/core-commerce/checkout-api',
      commitSha: '4d12e8b0a17c99f2',
      branch: 'main',
      sourceProvider: 'gitlab',
    },
    evidenceChain: [
      {
        dependencyPath: [
          { id: 1, name: 'checkout-api', version: 'v1.19.4' },
          { id: 2, name: 'auth-sdk', version: 'v2.1.0' },
        ],
        callSites: [
          {
            file: 'cmd/api/router.go',
            line: 67,
            symbol: 'auth.VerifyForwardedSession',
            snippet: 'r.Use(auth.VerifyForwardedSession(cfg.TrustProxy))',
            kind: 'indirect_call',
          },
        ],
      },
    ],
    searchScope: 'cmd/**/*.go, internal/http/**/*.go',
    failureReason: '',
    sourceHash: 'sha256:demo-102',
    cachedFromId: null,
    triggerKind: 'auto',
    triggeredBy: null,
    reviewedBy: null,
    reviewedAt: null,
    reviewConclusion: null,
    reviewAction: null,
    reviewNote: null,
    createdAt: hoursAgo(9),
    updatedAt: hoursAgo(9),
  },
  103: {
    id: 3,
    assessmentId: 103,
    verdict: 'not_used',
    confidence: 0.91,
    surfaceRevision: 1,
    surface: null,
    source: {
      repoUrl: 'https://git.example.internal/finance-platform/ledger-worker',
      commitSha: '7c31b5e9a204d118',
      branch: 'main',
      sourceProvider: 'gitlab',
    },
    evidenceChain: [],
    searchScope: 'internal/**/*.go',
    failureReason: '',
    sourceHash: 'sha256:demo-103',
    cachedFromId: null,
    triggerKind: 'auto',
    triggeredBy: null,
    reviewedBy: null,
    reviewedAt: null,
    reviewConclusion: null,
    reviewAction: null,
    reviewNote: null,
    createdAt: daysAgo(1),
    updatedAt: daysAgo(1),
  },
}

const ALERTS: AlertDetail[] = [
  {
    id: 1,
    kind: 'production',
    state: 'working',
    standing: 'affected',
    urgency: 'immediate',
    score: 9.8,
    kev: true,
    version: 3,
    openedAt: daysAgo(2),
    closedAt: null,
    acceptedUntil: null,
    codeUsageVerdict: 'used',
    severity: 'critical',
    service: { id: 1, name: 'payment-gateway' },
    vulnerability: { id: 1, key: 'CVE-2026-21408' },
    environment: { id: 1, name: 'prod-tw-1', state: 'confirmed', completeAt: hoursAgo(1) },
    assignee: { id: 4, name: 'Ken Huang (Developer)' },
    pending: false,
    canWork: true,
    waitingSince: null,
    conflicts: [],
    predecessor: null,
    successor: null,
    requests: [],
    blockers: [{ code: 'still_affected', builds: ['build-482'] }],
    actions: ['fix', 'exclude'],
    versions: [
      {
        id: 11,
        name: 'build-482',
        version: 'v2.8.0',
        state: 'affected',
        changedAt: daysAgo(2),
        sbomId: 501,
        count: 3,
        status: 'running',
        source: CODE_USAGE_BY_ASSESSMENT[101]!.source,
        assessment: {
          id: 101,
          verdict: 'confirmed',
          reason: 'version_in_range',
          component: 'github.com/acme/tls-parser v1.4.2',
        },
        codeUsage: CODE_USAGE_BY_ASSESSMENT[101]!,
      },
    ],
  },
  {
    id: 2,
    kind: 'production',
    state: 'acknowledged',
    standing: 'affected',
    urgency: 'immediate',
    score: 8.6,
    kev: true,
    version: 2,
    openedAt: daysAgo(4),
    closedAt: null,
    acceptedUntil: null,
    codeUsageVerdict: 'possibly_used',
    severity: 'high',
    service: { id: 2, name: 'checkout-api' },
    vulnerability: { id: 2, key: 'CVE-2026-19832' },
    environment: { id: 1, name: 'prod-tw-1', state: 'confirmed', completeAt: hoursAgo(1) },
    assignee: { id: 3, name: 'Mei Wu (Team Owner)' },
    pending: false,
    canWork: true,
    waitingSince: null,
    conflicts: [],
    predecessor: null,
    successor: null,
    requests: [],
    blockers: [{ code: 'still_affected', builds: ['build-319'] }],
    actions: ['start', 'fix', 'exclude'],
    versions: [
      {
        id: 12,
        name: 'build-319',
        version: 'v1.19.4',
        state: 'affected',
        changedAt: daysAgo(4),
        sbomId: 502,
        count: 2,
        status: 'running',
        source: CODE_USAGE_BY_ASSESSMENT[102]!.source,
        assessment: {
          id: 102,
          verdict: 'confirmed',
          reason: 'version_in_range',
          component: 'github.com/example/auth-sdk v2.1.0',
        },
        codeUsage: CODE_USAGE_BY_ASSESSMENT[102]!,
      },
    ],
  },
  {
    id: 3,
    kind: 'production',
    state: 'open',
    standing: 'affected',
    urgency: 'immediate',
    score: 9.1,
    kev: false,
    version: 1,
    openedAt: daysAgo(1),
    closedAt: null,
    acceptedUntil: null,
    codeUsageVerdict: 'not_used',
    severity: 'critical',
    service: { id: 4, name: 'ledger-worker' },
    vulnerability: { id: 3, key: 'CVE-2026-17504' },
    environment: { id: 2, name: 'prod-sg-2', state: 'confirmed', completeAt: hoursAgo(2) },
    assignee: null,
    pending: false,
    canWork: true,
    waitingSince: daysAgo(1),
    conflicts: [],
    predecessor: null,
    successor: null,
    requests: [],
    blockers: [{ code: 'still_affected', builds: ['build-210'] }],
    actions: ['acknowledge', 'start', 'exclude'],
    versions: [
      {
        id: 13,
        name: 'build-210',
        version: 'v3.2.1',
        state: 'affected',
        changedAt: daysAgo(1),
        sbomId: 503,
        count: 4,
        status: 'running',
        source: CODE_USAGE_BY_ASSESSMENT[103]!.source,
        assessment: {
          id: 103,
          verdict: 'confirmed',
          reason: 'version_in_range',
          component: 'github.com/acme/xml-bridge v0.9.4',
        },
        codeUsage: CODE_USAGE_BY_ASSESSMENT[103]!,
      },
    ],
  },
  {
    id: 4,
    kind: 'production',
    state: 'accepted',
    standing: 'affected',
    urgency: 'daily',
    score: 7.5,
    kev: false,
    version: 2,
    openedAt: daysAgo(8),
    closedAt: null,
    acceptedUntil: daysFromNow(9),
    codeUsageVerdict: 'used',
    severity: 'high',
    service: { id: 3, name: 'billing-portal' },
    vulnerability: { id: 4, key: 'CVE-2026-14210' },
    environment: { id: 1, name: 'prod-tw-1', state: 'confirmed', completeAt: hoursAgo(1) },
    assignee: { id: 3, name: 'Mei Wu (Team Owner)' },
    pending: false,
    canWork: true,
    waitingSince: null,
    conflicts: [],
    predecessor: null,
    successor: null,
    requests: [],
    blockers: [],
    actions: ['resume', 'fix'],
    versions: [
      {
        id: 14,
        name: 'build-105',
        version: 'v4.0.2',
        state: 'affected',
        changedAt: daysAgo(8),
        sbomId: 504,
        count: 2,
        status: 'running',
        source: null,
        assessment: {
          id: 104,
          verdict: 'confirmed',
          reason: 'version_in_range',
          component: 'json-schema-validator 1.8.0',
        },
        codeUsage: null,
      },
    ],
  },
]

const ACTIVITIES: Record<number, Activity[]> = {
  1: [
    {
      id: 1,
      action: 'opened',
      from: null,
      to: 'open',
      actor: null,
      note: 'Deterministic SBOM match confirmed github.com/acme/tls-parser v1.4.2 in prod-tw-1.',
      at: daysAgo(2),
      detail: { affected: ['v2.8.0'], score: 9.8, kev: true, urgency: 'immediate' },
    },
    {
      id: 2,
      action: 'start',
      from: 'open',
      to: 'working',
      actor: { id: 4, name: 'Ken Huang (Developer)' },
      note: 'Confirmed ParseClientHello call site in internal/tls/handshake.go:142; preparing v1.4.5 upgrade.',
      at: hoursAgo(5),
      detail: { assignee: 'Ken Huang (Developer)' },
    },
  ],
}

const ARTICLES: Article[] = [
  {
    id: 301,
    title: 'Active exploitation observed for TLS ClientHello extension parser flaw (CVE-2026-21408)',
    excerpt: 'Security advisories report active probing targeting services built with acme/tls-parser prior to v1.4.5.',
    url: 'https://example.internal/advisories/cve-2026-21408',
    publishedAt: daysAgo(3),
    at: daysAgo(3),
    withdrawn: false,
    unconfirmed: false,
    digest: {
      title: 'TLS ClientHello 越界讀取漏洞（CVE-2026-21408）',
      summary: '建議優先盤點呼叫 ParseClientHello() 的對外服務，並升級至 tls-parser v1.4.5。',
    },
    source: { id: 4, name: 'Security Advisories', trust: 'B' },
    vulnerabilities: [{ key: 'CVE-2026-21408', score: 9.8, kev: true, confirmed: true }],
  },
]

const DIGEST: DailyDigest = {
  id: 1,
  day: daysAgo(0).slice(0, 10),
  title: '每日公開情資摘要：TLS ClientHello 漏洞列為 KEV',
  summary: 'CISA 今日新增 CVE-2026-21408 至 KEV 清單，影響 tls-parser v1.4.5 之前的版本。',
  createdAt: hoursAgo(2),
}

const WATCHLISTS: Watchlist[] = [
  { id: 1, name: 'Payments TLS & Auth Stack', team: TEAMS[0]!, severity: 'high', notify: true, version: 1, canManage: true, createdAt: daysAgo(10), createdBy: { id: 2, name: 'Claire Lin' }, terms: [{ kind: 'package', value: 'tls-parser' }] },
]

// The original documents behind the news and the first advisory.
const DOCUMENTS = [
  ...ARTICLES.map(a => ({
    id: a.id, kind: 'article', externalId: a.url, title: a.title, excerpt: a.excerpt, body: a.excerpt, url: a.url,
    publishedAt: a.publishedAt, modifiedAt: a.publishedAt, withdrawn: false, source: a.source,
    score: null, key: a.vulnerabilities[0]?.key ?? null,
  })),
  {
    id: 201, kind: 'vulnerability', externalId: 'CVE-2026-21408', title: 'CVE-2026-21408 Advisory',
    excerpt: 'Out-of-bounds read while parsing ClientHello extensions.', body: 'Out-of-bounds read while parsing ClientHello extensions. Versions before 1.4.5 are affected.',
    url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-21408', publishedAt: daysAgo(4), modifiedAt: daysAgo(3), withdrawn: false,
    source: { id: 1, name: 'NVD Feed', trust: 'A' }, score: 9.8, key: 'CVE-2026-21408',
  },
]

const NOTIFICATIONS: Received[] = [
  {
    id: 901,
    kind: 'alert',
    vulnerability: { id: 1, key: 'CVE-2026-21408' },
    urgency: 'immediate',
    score: 9.8,
    kev: true,
    hours: null,
    since: null,
    until: null,
    source: null,
    channel: null,
    watchlist: null,
    items: null,
    held: null,
    createdAt: hoursAgo(4),
    readAt: null,
    alerts: 1,
  },
  {
    id: 902,
    kind: 'daily',
    vulnerability: null,
    urgency: null,
    score: null,
    kev: false,
    hours: null,
    since: daysAgo(1),
    until: hoursAgo(1),
    source: null,
    channel: null,
    watchlist: null,
    items: 4,
    held: null,
    createdAt: hoursAgo(6),
    readAt: hoursAgo(5),
    alerts: 4,
  },
]

function toAlertItem(a: AlertDetail): AlertItem {
  return {
    id: a.id,
    kind: a.kind,
    state: a.state,
    standing: a.standing,
    urgency: a.urgency,
    score: a.score,
    kev: a.kev,
    version: a.version,
    openedAt: a.openedAt,
    closedAt: a.closedAt,
    acceptedUntil: a.acceptedUntil,
    codeUsageVerdict: a.codeUsageVerdict,
    service: a.service,
    vulnerability: a.vulnerability,
    environment: a.environment,
    assignee: a.assignee,
    pending: a.pending,
    versions: a.versions.map(v => ({ id: v.id, name: v.name, version: v.version, state: v.state })),
  }
}

const sourceOf = (id: number, name: string, kind: string, url: string, trust: string, intervalMinutes: number, hours: number): Source => ({
  id, name, kind, url, redirectHosts: [], trust, enabled: true, intervalMinutes, version: 1, overdue: false, offline: false,
  importedAt: null, collectedAt: null, nextRun: new Date(now + intervalMinutes * 30000).toISOString(), lastAttempt: hoursAgo(hours), lastSuccess: hoursAgo(hours),
  coveredFrom: daysAgo(365), coveredTo: hoursAgo(hours), failures: 0, progress: null, gap: null, pendingReview: null,
  lastRun: { id, state: 'succeeded', startedAt: hoursAgo(hours), finishedAt: hoursAgo(hours), added: 4, revised: 2, unchanged: 120, rejected: 0, rejectedIds: [], errorCode: null },
})
const SOURCES: Source[] = [
  sourceOf(1, 'NVD Feed', 'nvd', 'https://services.nvd.nist.gov/rest/json/cves/2.0', 'A', 120, 1),
  sourceOf(2, 'OSV Advisory Feed', 'osv', 'https://osv-vulnerabilities.storage.googleapis.com/', 'A', 120, 1),
  sourceOf(3, 'CISA KEV Catalog', 'kev', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 'A', 360, 2),
  sourceOf(4, 'Security Advisories', 'feed', 'https://example.internal/advisories/feed.xml', 'B', 60, 1),
]

const people = (...keys: string[]): Named[] => keys.map(key => ({ id: DEMO_ACCOUNTS[key]!.id, name: DEMO_ACCOUNTS[key]!.name }))
const POLICIES: PolicyDetail[] = [
  { scope: 'team', id: 1, name: TEAMS[0]!.name, version: 1, mail: true, mailboxes: ['payments-sec@example.internal'], slackChannel: 'C0PAYMENTS', popups: false, people: people('alex.admin', 'mei.owner', 'ken.dev', 'pat.viewer'), channels: { mail: true, slack: true }, inherited: false, candidates: [] },
]

// A service without its own policy follows the one of its team.
function inheritedPolicy(id: number): PolicyDetail {
  const service = SERVICES.find(s => s.id === id)
  const team = POLICIES.find(p => p.scope === 'team' && p.id === service?.team?.id)
  return {
    scope: 'service', id, name: service?.name ?? null, version: 0, mail: team?.mail ?? true, mailboxes: team?.mailboxes ?? [], slackChannel: team?.slackChannel ?? null,
    popups: team?.popups ?? true, people: team?.people ?? people('mei.owner'), channels: { mail: true, slack: true }, inherited: true, candidates: people('mei.owner', 'ken.dev'),
  }
}

const DELIVERY: Delivery = { id: 1, version: 1, notificationId: 901, kind: 'alert', vulnerability: 'CVE-2026-21408', channel: 'slack', target: 'C0PAYMENTS', state: 'sent', attempts: 1, nextAt: null, error: null, receipt: 'ok', createdAt: hoursAgo(4), finishedAt: hoursAgo(4) }

// What the AI wrote about a report, or that it wrote nothing.
function digestOf(article?: Article): DigestStatus {
  if (!article?.digest) return { state: 'none', outdated: false, digest: null, fixes: [] }
  return {
    state: 'done', outdated: false,
    digest: {
      id: article.id, day: null, ...article.digest, threat: 'exploitation', technologies: ['network'],
      points: [{ title: '升級 tls-parser', text: '升級至 v1.4.5 或更新版本。', sources: [1] }],
      generator: { mode: 'corgi', name: 'demo-analyst' }, createdAt: hoursAgo(2),
      sources: [{ number: 1, documentId: article.id, kind: 'article', title: article.title, url: article.url, source: article.source.name, trust: article.source.trust, publishedAt: article.publishedAt, withdrawn: false, cited: true }],
    },
    fixes: [{ key: 'CVE-2026-21408', package: 'github.com/acme/tls-parser', release: '', versions: ['1.4.5'] }],
  }
}

function organizationOf(kind: string, params: URLSearchParams, user: DemoAccount): OrganizationItem[] {
  if (params.get('state') === 'disabled') return []
  const admin = user.roles.includes('system_admin')
  const owns = (id?: number) => user.memberships.some(m => m.role === 'team_owner' && m.teamId === id)
  const all = kind === 'teams' ? TEAMS.map(item => ({ ...item, owner: item.id, team: null, project: null }))
    : kind === 'projects' ? PROJECTS.map(item => ({ ...item, owner: item.teamId, project: null }))
      : SERVICES.map(item => ({ ...item, owner: item.team?.id }))
  const q = (params.get('q') ?? '').toLowerCase()
  return all.filter(item => (admin || owns(item.owner)) && item.name.toLowerCase().includes(q))
    .map(({ id, name, team, project, owner }) => ({ id, name, version: 1, disabledAt: null, canManage: admin || owns(owner), team, project }))
}

// The demo keeps these changes until the page is reloaded. Every other one is
// refused, because an answer that looks saved would mislead.
const KEPT = [
  /^POST sessions$/, /^DELETE sessions\/current$/, /^PUT notifications\/(read|\d+\/read)$/, /^PUT services\/\d+\/environments$/,
  /^POST alerts\/\d+\/actions$/, /^POST assessments\/\d+\/code-usage\/(analyze|confirm)$/,
  /^PUT sources\/\d+$/, /^POST sources\/\d+\/sync$/, /^(PUT|DELETE) notification-policies\/\w+\/\d+$/,
]

// Embedded website previews never read or change the standalone demo session.
let previewIdentity: string | null | undefined

function getCurrentAccount(): DemoAccount | null {
  if (previewIdentity !== undefined) return DEMO_ACCOUNTS[previewIdentity ?? ''] ?? null
  try {
    const key = sessionStorage.getItem(STORAGE_KEY)
    if (key && DEMO_ACCOUNTS[key]) return DEMO_ACCOUNTS[key]!
  } catch {
    /* ignore */
  }
  return null
}

function setCurrentAccount(key: string | null) {
  if (previewIdentity !== undefined) {
    previewIdentity = key
    return
  }
  try {
    if (key) sessionStorage.setItem(STORAGE_KEY, key)
    else sessionStorage.removeItem(STORAGE_KEY)
  } catch {
    /* ignore */
  }
}

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

function pageOf<T>(items: T[]): Page<T> {
  return { items, nextCursor: null, total: items.length }
}

function buildOverview(user: DemoAccount): Overview {
  const isSecurity = user.roles.includes('system_admin') || user.roles.includes('security_admin')
  const openAlerts = ALERTS.filter(a => !a.closedAt)
  const alertLines = openAlerts.map(a => ({
    id: a.id,
    state: a.state,
    urgency: a.urgency,
    score: a.score,
    kev: a.kev,
    openedAt: a.openedAt,
    closedAt: a.closedAt,
    acceptedUntil: a.acceptedUntil,
    codeUsageVerdict: a.codeUsageVerdict,
    severity: a.severity ?? 'high',
    vulnerability: a.vulnerability,
    service: a.service,
    environment: a.environment?.name ?? null,
    assignee: a.assignee,
  }))

  return {
    role: isSecurity ? 'security' : 'team',
    health: {
      status: 'healthy',
      agentMode: 'corgi',
      agentUndetermined: 0,
      agentFailed: 0,
      issues: [],
    },
    funnel: {
      publicMajor: 12,
      versionConfirmed: openAlerts.length,
      used: openAlerts.filter(a => a.codeUsageVerdict === 'used').length,
      possiblyUsed: openAlerts.filter(a => a.codeUsageVerdict === 'possibly_used').length,
      codeUsed: openAlerts.filter(a => a.codeUsageVerdict === 'used' || a.codeUsageVerdict === 'possibly_used').length,
      notUsed: openAlerts.filter(a => a.codeUsageVerdict === 'not_used').length,
      pendingAnalysis: 0,
    },
    severityBands: {
      total: openAlerts.length,
      immediate: openAlerts.filter(a => a.urgency === 'immediate').length,
      critical: openAlerts.filter(a => (a.score ?? 0) >= 9).length,
      high: openAlerts.filter(a => (a.score ?? 0) >= 7 && (a.score ?? 0) < 9).length,
      medium: openAlerts.filter(a => (a.score ?? 0) >= 4 && (a.score ?? 0) < 7).length,
      low: openAlerts.filter(a => (a.score ?? 0) > 0 && (a.score ?? 0) < 4).length,
      unscored: 0,
    },
    alerts: {
      immediate: openAlerts.filter(a => a.urgency === 'immediate').length,
      other: openAlerts.filter(a => a.urgency !== 'immediate').length,
      waiting: openAlerts.filter(a => !a.assignee).length,
      assigned: openAlerts.filter(a => a.assignee?.id === user.id).length,
      items: alertLines,
    },
    inventory: {
      services: SERVICES.length,
      missing: 0,
      incomplete: 0,
      assessed: true,
      comparison: 'done',
      items: SERVICES.map(s => ({
        service: { id: s.id, name: s.name },
        build: 'build-482',
        version: 'v2.8.0',
        sbomId: 500 + s.id,
        updatedAt: hoursAgo(2),
        gaps: [],
      })),
    },
    unconfirmed: { total: 0, items: [] },
    sources: {
      enabled: 3,
      failing: 0,
      overdue: [],
      latest: hoursAgo(1),
      offline: 0,
      imported: null,
      collected: null,
    },
    news: {
      kind: isSecurity ? 'major' : 'related',
      vulnerabilities: VULNERABILITIES.slice(0, 3),
      articles: ARTICLES,
    },
    teams: isSecurity
      ? [
          { team: TEAMS[0]!, unfinished: 3, immediate: 2, waiting: 0, accepted: 1, before: 4, oldest: daysAgo(8) },
          { team: TEAMS[1]!, unfinished: 1, immediate: 1, waiting: 1, accepted: 0, before: 1, oldest: daysAgo(1) },
        ]
      : null,
    expiring: isSecurity ? { total: 1, items: alertLines.filter(a => a.acceptedUntil) } : null,
    upgrades: !isSecurity
      ? {
          total: 2,
          items: [
            {
              name: 'tls-parser',
              version: 'v1.4.2',
              package: 'github.com/acme/tls-parser',
              services: [{ id: 1, name: 'payment-gateway' }],
              vulnerabilities: 1,
              unfixed: 0,
              score: 9.8,
              kev: true,
              target: 'v1.4.5',
            },
            {
              name: 'auth-sdk',
              version: 'v2.1.0',
              package: 'github.com/example/auth-sdk',
              services: [{ id: 2, name: 'checkout-api' }],
              vulnerabilities: 1,
              unfixed: 0,
              score: 8.6,
              kev: true,
              target: 'v2.2.0',
            },
          ],
        }
      : null,
    progress: !isSecurity
      ? {
          states: { open: 1, acknowledged: 1, working: 1, accepted: 1 },
          items: alertLines.map(a => ({ ...a, affected: ['v2.8.0'], exited: [] })),
        }
      : null,
  }
}

const environments = new Map<number, Classification[]>()
function settingsFor(id: number) {
  if (!environments.has(id)) {
    environments.set(id, [{ id: 1, name: 'prod-tw-1', production: true, source: 'inherited', version: 1 }])
  }
  return environments.get(id)!
}

function handleApiRequest(url: URL, method: string, bodyText?: string, language = 'zh-TW'): Response {
  const path = url.pathname.replace(/^\/api\/v1\//, '')
  const params = url.searchParams
  const user = getCurrentAccount()

  if (path === 'status') {
    return jsonResponse({ status: 'ready', version: 'dev' })
  }

  if (path === 'sessions/options') {
    return jsonResponse({ csrf: 'demo-csrf-token', oidc: false, requireMfa: false })
  }

  if (path === 'sessions' && method === 'POST') {
    let payload: { name?: string } = {}
    try {
      payload = bodyText ? JSON.parse(bodyText) : {}
    } catch {
      payload = {}
    }
    const raw = (payload.name ?? '').trim().toLowerCase()
    const resolvedKey = DEMO_ACCOUNTS[raw] ? raw : ROLE_TO_KEY[raw] ?? 'alex.admin'
    setCurrentAccount(resolvedKey)
    return jsonResponse({ mfaRequired: false })
  }

  if (path === 'sessions/current' && method === 'DELETE') {
    setCurrentAccount(null)
    return jsonResponse({ ok: true })
  }

  if (!user) {
    return jsonResponse({ code: 'unauthorized', message: '請先登入系統' }, 401)
  }

  if (method !== 'GET' && !KEPT.some(pattern => pattern.test(method + ' ' + path))) {
    return jsonResponse({
      code: 'demo_read_only',
      message: language.startsWith('zh') ? '展示站不提供這項操作，資料沒有變更。' : 'The demo does not support this action. Nothing was changed.',
    }, 403)
  }

  if (path === 'me') {
    const { id, name, roles, memberships } = user
    return jsonResponse({ id, name, roles, memberships, csrf: 'demo-csrf-token', oidc: false, totpEnrolled: false })
  }

  if (path === 'me/security') {
    return jsonResponse({ totpEnrolled: user.totpEnrolled, oidc: false, sessions: 1 })
  }

  if (path === 'overview') {
    return jsonResponse(buildOverview(user))
  }

  if (path === 'notifications/status') {
    return jsonResponse({ unread: NOTIFICATIONS.filter(n => !n.readAt).length, popups: 0, latest: NOTIFICATIONS[0]?.id ?? null })
  }

  if (path === 'notifications') {
    const unreadOnly = params.get('unread') === '1'
    return jsonResponse(pageOf(unreadOnly ? NOTIFICATIONS.filter(n => !n.readAt) : NOTIFICATIONS))
  }

  if (path === 'notifications/read' && method === 'PUT') {
    for (const n of NOTIFICATIONS) {
      if (!n.readAt) n.readAt = new Date().toISOString()
    }
    return jsonResponse({ ok: true })
  }

  if (/^notifications\/\d+\/read$/.test(path)) {
    const id = Number(path.split('/')[1])
    const found = NOTIFICATIONS.find(n => n.id === id)
    if (found) found.readAt = (JSON.parse(bodyText ?? '{}') as { read?: boolean }).read ? new Date().toISOString() : null
    return jsonResponse({ id })
  }

  if (/^notifications\/\d+$/.test(path)) {
    const id = Number(path.split('/')[1])
    const found = NOTIFICATIONS.find(n => n.id === id) ?? NOTIFICATIONS[0]!
    return jsonResponse({ ...found, recipient: true, alerts: [], digest: null, news: null })
  }

  if (path === 'digests') return jsonResponse(pageOf([DIGEST]))

  if (/^digests\/\d+$/.test(path)) {
    const detail: PublicDigest = {
      ...DIGEST,
      threat: 'exploitation',
      technologies: [],
      points: [{ title: 'TLS ClientHello 越界讀取', text: '建議優先盤點對外服務，並升級至 tls-parser v1.4.5。', sources: [1] }],
      generator: { mode: 'corgi', name: 'demo-analyst' },
      sources: ARTICLES.slice(0, 1).map(a => ({
        number: 1, documentId: a.id, kind: 'article', title: a.title, url: a.url, source: a.source.name,
        trust: a.source.trust, publishedAt: a.publishedAt, withdrawn: false, cited: true,
      })),
    }
    return jsonResponse(detail)
  }

  if (path === 'documents') {
    const q = (params.get('q') ?? '').toLowerCase()
    const kind = params.get('kind')
    return jsonResponse(pageOf(DOCUMENTS
      .filter(d => (!kind || d.kind === kind) && (d.title + d.excerpt).toLowerCase().includes(q))
      .map(({ body: _, key, ...d }) => ({ ...d, vulnerabilities: key ? [key] : [] }))))
  }

  if (/^documents\/\d+$/.test(path)) {
    const found = DOCUMENTS.find(d => d.id === Number(path.split('/')[1])) ?? DOCUMENTS[0]!
    const { excerpt: _excerpt, score: _score, key: _key, ...document } = found
    return jsonResponse({
      ...document,
      origins: [],
      vulnerabilities: found.key ? [{ id: 1, key: found.key, aliases: [] }] : [],
      affected: found.kind === 'vulnerability'
        ? [{ package: 'github.com/acme/tls-parser', release: '', otherwise: 'unaffected', conditional: false, spans: [{ from: '1.2.0', before: '1.4.5', status: 'affected' }] }]
        : [],
      revisions: [{ id: found.id, digest: 'd3m0' + '0'.repeat(60), modifiedAt: found.modifiedAt, fetchedAt: hoursAgo(4), withdrawn: false, current: true, scores: [] }],
      related: DOCUMENTS.filter(d => d.key === found.key && d.id !== found.id)
        .map(d => ({ id: d.id, title: d.title, kind: d.kind, url: d.url, source: d.source.name, trust: d.source.trust, sameOrigin: false })),
    })
  }

  if (path === 'alerts') {
    const q = (params.get('q') ?? '').toLowerCase()
    const state = params.get('state') ?? ''
    const urgency = params.get('urgency') ?? ''
    const severity = params.get('severity') ?? ''
    const codeUsage = params.get('codeUsage') ?? ''
    const serviceId = params.get('service') ? Number(params.get('service')) : null
    const mine = params.get('mine') === '1'

    let items = ALERTS.slice()
    if (q) items = items.filter(a => a.vulnerability.key.toLowerCase().includes(q) || a.service.name.toLowerCase().includes(q))
    if (state === 'active') items = items.filter(a => !a.closedAt)
    else if (state && state !== 'all') items = items.filter(a => a.state === state)
    if (urgency) items = items.filter(a => a.urgency === urgency)
    if (severity) items = items.filter(a => a.severity === severity)
    if (codeUsage) {
      const allowed = codeUsage.split(',')
      items = items.filter(a => allowed.includes(a.codeUsageVerdict ?? 'unanalyzed'))
    }
    if (serviceId) items = items.filter(a => a.service.id === serviceId)
    const kind = params.get('kind')
    if (kind) items = items.filter(a => a.kind === kind)
    if (params.get('pending') === '1') items = items.filter(a => a.pending)
    if (mine) items = items.filter(a => a.assignee?.id === user.id)
    return jsonResponse(pageOf(items.map(toAlertItem)))
  }

  if (/^alerts\/\d+$/.test(path)) {
    const id = Number(path.split('/')[1])
    const found = ALERTS.find(a => a.id === id) ?? ALERTS[0]!
    const { severity: _, ...detail } = found
    return jsonResponse(detail)
  }

  if (/^alerts\/\d+\/remediations$/.test(path)) {
    return jsonResponse(pageOf([]))
  }
  if (/^alerts\/\d+\/activities$/.test(path)) {
    const id = Number(path.split('/')[1])
    return jsonResponse(pageOf(ACTIVITIES[id] ?? ACTIVITIES[1]!))
  }

  if (/^alerts\/\d+\/assignees$/.test(path)) {
    return jsonResponse(pageOf(Object.values(DEMO_ACCOUNTS).map(a => ({ id: a.id, name: a.name }))))
  }

  if (/^alerts\/\d+\/actions$/.test(path) && method === 'POST') {
    const id = Number(path.split('/')[1])
    const found = ALERTS.find(a => a.id === id)
    if (found) {
      let payload: { action?: string } = {}
      try {
        payload = bodyText ? JSON.parse(bodyText) : {}
      } catch {
        payload = {}
      }
      if (payload.action === 'acknowledge') found.state = 'acknowledged'
      if (payload.action === 'start') found.state = 'working'
      if (payload.action === 'fix') found.state = 'fixed'
      if (payload.action === 'exclude') {
        found.state = 'excluded'
        found.closedAt = new Date().toISOString()
      }
      found.version += 1
    }
    return jsonResponse(found ?? ALERTS[0])
  }

  if (/^(alerts\/\d+\/report|vulnerabilities\/[^/]+\/report|services\/\d+\/vex)$/.test(path)) {
    const format = params.get('format') ?? 'markdown'
    const isJson = format.includes('vex') || format === 'json'
    const content = isJson
      ? JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', demo: true }, null, 2)
      : '# Pointer Synthetic Impact Report\n\nGenerated in browser live-demo mode.\n'
    return new Response(content, {
      status: 200,
      headers: {
        'content-type': isJson ? 'application/json' : 'text/markdown; charset=utf-8',
        'content-disposition': `attachment; filename="pointer-demo-report.${isJson ? 'json' : 'md'}"`,
      },
    })
  }

  if (path === 'vulnerabilities') {
    const q = (params.get('q') ?? '').toLowerCase()
    const kev = params.get('kev') === 'true'
    const major = params.get('major') === 'true'
    let items = VULNERABILITIES.slice()
    if (q) items = items.filter(v => v.key.toLowerCase().includes(q) || (v.title ?? '').toLowerCase().includes(q))
    if (kev) items = items.filter(v => v.kev)
    if (major) items = items.filter(v => v.kev || (v.score ?? 0) >= 9)
    return jsonResponse(pageOf(items))
  }

  if (/^vulnerabilities\/[^/]+\/surfaces$/.test(path)) {
    const key = decodeURIComponent(path.split('/')[1] ?? '')
    return jsonResponse(
      SURFACES[key] ?? { state: 'none', outdated: false, items: [] },
    )
  }

  if (/^vulnerabilities\/[^/]+\/impact$/.test(path)) {
    const key = decodeURIComponent(path.split('/')[1] ?? '')
    const matchingAlerts = ALERTS.filter(a => a.vulnerability.key === key)
    const impactItems: Impact[] = matchingAlerts.map(a => ({
      service: a.service,
      project: SERVICES.find(s => s.id === a.service.id)!.project,
      team: SERVICES.find(s => s.id === a.service.id)!.team,
      canWork: a.canWork,
      alerts: [
        {
          id: a.id,
          state: a.state,
          urgency: a.urgency,
          score: a.score,
          kev: a.kev,
          openedAt: a.openedAt,
          closedAt: a.closedAt,
          acceptedUntil: a.acceptedUntil,
          codeUsageVerdict: a.codeUsageVerdict,
          severity: a.severity ?? 'high',
          vulnerability: a.vulnerability,
          service: a.service,
          environment: a.environment?.name ?? null,
          assignee: a.assignee,
        },
      ],
      total: a.versions.length,
      environments: a.environment
        ? [
            {
              id: a.environment.id,
              name: a.environment.name,
              production: true,
              state: 'confirmed',
              completeAt: hoursAgo(1),
              versions: a.versions.map(v => ({
                build: v.name,
                version: v.version,
                count: v.count,
                status: 'running',
                verdict: 'confirmed',
                reason: null,
              })),
            },
          ]
        : [],
      hits: a.versions.map(v => ({
        assessmentId: v.assessment?.id ?? 101,
        verdict: 'confirmed',
        reason: 'version_in_range',
        urgency: a.urgency,
        exempt: false,
        build: { id: v.id, name: v.name, version: v.version },
        sbomId: v.sbomId ?? 501,
        running: a.environment ? [{ environment: a.environment.name, production: true, count: v.count, status: 'running' }] : [],
        source: v.source,
        codeUsage: v.codeUsage,
        component: { id: 1, name: v.assessment?.component ?? 'component', version: v.version, softwareId: 1, category: 'direct' },
        path: [{ id: 1, name: a.service.name, version: v.version }],
        parents: 1,
      })),
    }))
    return jsonResponse(pageOf(impactItems))
  }

  if (/^vulnerabilities\/[^/]+\/digest$/.test(path)) {
    return jsonResponse(digestOf(ARTICLES.find(a => a.vulnerabilities.some(v => v.key === decodeURIComponent(path.split('/')[1] ?? '')))))
  }

  if (/^vulnerabilities\/[^/]+$/.test(path)) {
    const key = decodeURIComponent(path.split('/')[1] ?? '')
    const base = VULNERABILITIES.find(v => v.key === key) ?? VULNERABILITIES[0]!
    const detail: VulnerabilityDetail = {
      ...base,
      aliases: ['GHSA-demo-' + base.id],
      description: {
        text: `${base.title ?? base.key}. Synthetic demo advisory payload illustrating Pointer two-stage version and code-usage analysis.`,
        documentId: 201,
        source: 'NVD',
      },
      exploitation: base.kev
        ? {
            documentId: 201,
            listedAt: daysAgo(2),
            action: 'Apply vendor patch or mitigate external input before due date.',
            dueDate: daysFromNow(14),
          }
        : null,
      affected: [
        {
          package: base.products[0] ?? 'pkg:demo/component',
          release: '',
          otherwise: 'unaffected',
          conditional: false,
          spans: [{ from: '1.2.0', before: '1.4.5', status: 'affected' }],
          documentId: 201,
          source: 'NVD',
          trust: 'A',
          fixed: ['1.4.5'],
        },
      ],
      documents: [
        {
          id: 201,
          kind: 'vulnerability',
          title: `${base.key} Advisory`,
          url: `https://nvd.nist.gov/vuln/detail/${base.key}`,
          source: 'NVD',
          trust: 'A',
          publishedAt: base.publishedAt,
          modifiedAt: base.updatedAt,
          withdrawn: false,
          origins: [`https://nvd.nist.gov/vuln/detail/${base.key}`],
          scores: [{ base: base.score ?? 8.0, cvss: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', origin: 'NVD', package: null }],
        },
      ],
      history: [
        {
          documentId: 201,
          source: 'NVD',
          modifiedAt: base.updatedAt,
          fetchedAt: hoursAgo(4),
          withdrawn: false,
          score: base.score,
          current: true,
        },
      ],
      news: [],
    }
    return jsonResponse(detail)
  }

  if (path === 'assessments') {
    const items: Assessment[] = ALERTS.map(a => {
      const v = a.versions[0]!
      return {
        id: v.assessment?.id ?? 100 + a.id,
        verdict: 'confirmed',
        reason: 'version_in_range',
        disputed: false,
        urgency: a.urgency,
        score: a.score,
        kev: a.kev,
        category: 'direct',
        exempt: false,
        current: true,
        createdAt: a.openedAt,
        sbomId: v.sbomId ?? 501,
        codeUsageVerdict: a.codeUsageVerdict,
        service: a.service,
        build: { id: v.id, name: v.name, version: v.version },
        component: { id: 1, name: v.assessment?.component ?? 'component', version: v.version, purl: null },
        vulnerability: a.vulnerability,
      }
    })
    return jsonResponse(pageOf(items))
  }

  if (/^assessments\/\d+$/.test(path)) {
    const id = Number(path.split('/')[1])
    const cu = CODE_USAGE_BY_ASSESSMENT[id] ?? CODE_USAGE_BY_ASSESSMENT[101]!
    const alert = ALERTS.find(a => a.versions.some(v => v.assessment?.id === id)) ?? ALERTS[0]!
    const detail: AssessmentDetail = {
      id,
      verdict: 'confirmed',
      reason: 'version_in_range',
      disputed: false,
      urgency: alert.urgency,
      score: alert.score,
      kev: alert.kev,
      category: 'direct',
      exempt: false,
      current: true,
      createdAt: alert.openedAt,
      sbomId: alert.versions[0]?.sbomId ?? 501,
      codeUsageVerdict: alert.codeUsageVerdict,
      service: alert.service,
      build: { id: 1, name: alert.versions[0]?.name ?? 'build-482', version: alert.versions[0]?.version ?? 'v2.8.0' },
      component: { id: 1, name: alert.versions[0]?.assessment?.component ?? 'component', version: 'v1.4.2', purl: null },
      vulnerability: alert.vulnerability,
      canWork: true,
      codeUsage: cu,
      ruleVersion: 2,
      supersededAt: null,
      closedReason: null,
      evidence: [],
      scores: [],
      history: [],
      reviews: [],
      paths: [[{ id: 1, name: alert.service.name, version: 'v2.8.0' }, { id: 2, name: 'tls-parser', version: 'v1.4.2' }]],
      parents: 1,
    }
    return jsonResponse(detail)
  }

  if (/^assessments\/\d+\/code-usage\/(analyze|confirm)$/.test(path) && method === 'POST') {
    const id = Number(path.split('/')[1])
    const existing = CODE_USAGE_BY_ASSESSMENT[id] ?? CODE_USAGE_BY_ASSESSMENT[101]!
    if (path.endsWith('/confirm')) {
      let payload: { conclusion?: 'not_used' | 'used'; action?: 'exclude' | 'downgrade'; note?: string } = {}
      try {
        payload = bodyText ? JSON.parse(bodyText) : {}
      } catch {
        payload = {}
      }
      existing.reviewConclusion = payload.conclusion ?? 'not_used'
      existing.reviewAction = payload.action ?? 'downgrade'
      existing.reviewNote = payload.note ?? 'Confirmed in demo'
      existing.reviewedBy = { id: user.id, name: user.name }
      existing.reviewedAt = new Date().toISOString()
    } else {
      existing.updatedAt = new Date().toISOString()
    }
    return jsonResponse(path.endsWith('/analyze') ? { analysisJobId: null, codeUsage: existing } : existing)
  }

  if (path === 'services') {
    const q = (params.get('q') ?? '').toLowerCase()
    const items = q ? SERVICES.filter(s => s.name.toLowerCase().includes(q)) : SERVICES
    return jsonResponse(pageOf(items))
  }

  if (/^services\/\d+$/.test(path)) {
    const id = Number(path.split('/')[1])
    return jsonResponse(SERVICES.find(s => s.id === id) ?? SERVICES[0])
  }

  if (/^services\/\d+\/environments$/.test(path)) {
    const id = Number(path.split('/')[1])
    const items = settingsFor(id)
    if (method === 'GET') return jsonResponse(pageOf(items))
    if (!SERVICES.find(s => s.id === id)?.canManage) return jsonResponse({ code: 'forbidden' }, 403)
    const input = JSON.parse(bodyText ?? '{}') as Classification
    const old = items.find(item => item.name.toLowerCase() === input.name.toLowerCase())
    if ((old?.version ?? 0) !== input.version) return jsonResponse({ code: 'conflict' }, 409)
    const saved: Classification = { id: old?.id ?? items.length + 1, name: old?.name ?? input.name,
      production: input.production, source: 'explicit', version: input.version + 1 }
    items[saved.id - 1] = saved
    return jsonResponse(saved)
  }

  if (/^services\/\d+\/deployments$/.test(path)) {
    const envs: Environment[] = [
      {
        id: 1,
        name: 'prod-tw-1',
        production: true,
        state: 'confirmed',
        completeAt: hoursAgo(1),
        updatedAt: hoursAgo(1),
        conflicts: [],
        versions: [
          {
            buildId: 'build-482', deployedAt: hoursAgo(2), commitSha: '9f4c2a1d8e3b7a05',
            imageDigest: null, artifactType: 'jar', artifactDigest: 'sha256:' + 'a'.repeat(64),
            count: 3,
            status: 'running',
            observedAt: hoursAgo(1),
            reportId: 1,
            version: 'v2.8.0',
            historical: false,
            gap: null,
            sbomId: 501,
            risks: { immediate: 1, daily: 0, watch: 0, suspected: 0 },
          },
        ],
      },
    ]
    const items = settingsFor(Number(path.split('/')[1])).map(({ id, name, production }) =>
      id === 1 ? { ...envs[0], production } : { id, name, production, state: 'partial', completeAt: null, updatedAt: hoursAgo(0), conflicts: [], versions: [] })
    return jsonResponse({ items })
  }

  if (/^services\/\d+\/sboms$/.test(path)) {
    const sboms: Sbom[] = [
      {
        id: 501,
        number: 12,
        specVersion: '1.6',
        digest: 'sha256:sbom-demo-501',
        state: 'ready',
        errorCode: null,
        effective: true,
        components: 48,
        coverage: [{ category: 'direct', state: 'listed', count: 14, gaps: [] }],
        unlistedUnknown: 0,
        createdAt: daysAgo(2),
        createdBy: 3,
        ingestTokenId: null,
        jobId: 482, jobStatus: 'completed',
        service: { id: 1, name: 'payment-gateway' },
        build: {
          id: 1,
          name: 'build-482',
          version: 'v2.8.0',
          imageDigest: null, artifactType: 'jar', artifactDigest: 'sha256:' + 'a'.repeat(64),
          historical: false,
          rowVersion: 1,
          retiredAt: null,
          retiredBy: null,
          retirementEvidence: null,
          repoUrl: 'https://git.example.internal/core-commerce/payment-gateway',
          commitSha: '9f4c2a1d8e3b7a05',
          branch: 'main',
          sourceProvider: 'gitlab',
          ingestSource: 'ci',
        },
      },
    ]
    return jsonResponse(pageOf(sboms))
  }

  if (/^services\/\d+\/trend$/.test(path)) {
    return jsonResponse({ builds: [], weeks: [] })
  }

  if (/^services\/\d+\/ingest-tokens$/.test(path)) {
    return jsonResponse(pageOf([]))
  }

  if (path === 'projects') {
    return jsonResponse(pageOf(PROJECTS))
  }

  if (/^projects\/\d+$/.test(path)) {
    const id = Number(path.split('/')[1])
    return jsonResponse(PROJECTS.find(p => p.id === id) ?? PROJECTS[0])
  }

  if (path === 'components') return jsonResponse(pageOf(SOFTWARE))

  if (/^components\/\d+(\/occurrences)?$/.test(path)) {
    const item = SOFTWARE.find(c => c.id === Number(path.split('/')[1])) ?? SOFTWARE[0]!
    const version = item.sample[0]!
    const found = VULNERABILITIES.find(v => v.products.includes(item.package!))!
    if (path.endsWith('/occurrences')) {
      const places: Occurrence[] = SERVICES.slice(0, item.services).map(s => {
        const alert = ALERTS.find(a => a.service.id === s.id)!
        const built = alert.versions[0]!
        return {
          id: s.id, version, category: 'direct', service: { id: s.id, name: s.name }, build: { id: built.id, name: built.name, version: built.version },
          sbomId: built.sbomId ?? 501, historical: false, running: [{ environment: 'prod-tw-1', production: true, count: built.count, status: 'running' }],
          path: [{ id: 2, name: s.name, version: built.version }], parents: 1,
          risk: { confirmed: 1, suspected: 0, score: item.score, kev: item.kev },
        }
      })
      return jsonResponse(pageOf(places))
    }
    const detail: SoftwareDetail = {
      ...item,
      releases: [{ version, services: item.services, builds: item.services, production: item.services, confirmed: 1, suspected: 0 }],
      vulnerabilities: [{ key: found.key, title: found.title, verdict: 'confirmed', score: found.score, kev: found.kev, versions: [version], services: item.services }],
    }
    return jsonResponse(detail)
  }

  if (/^sboms\/\d+\/dependencies$/.test(path)) {
    const top: Dependency[] = [{ id: 1, name: 'tls-parser', version: 'v1.4.2', category: 'direct', leads: true, children: 0, risk: { confirmed: 1, suspected: 0, score: 9.8, kev: true } }]
    return jsonResponse(pageOf(params.get('parent') ? [] : top))
  }

  if (/^sboms\/\d+$/.test(path)) {
    return jsonResponse({
      id: 501,
      number: 12,
      specVersion: '1.6',
      digest: 'sha256:sbom-demo-501',
      state: 'ready',
      errorCode: null,
      effective: true,
      components: 2,
      coverage: [{ category: 'direct', state: 'listed', count: 2, gaps: [] }],
      unlistedUnknown: 0,
      createdAt: daysAgo(2),
      createdBy: 3,
      ingestTokenId: null,
      jobId: 482, jobStatus: 'completed',
      service: { id: 1, name: 'payment-gateway' },
      build: {
        id: 1,
        name: 'build-482',
        version: 'v2.8.0',
        imageDigest: null, artifactType: 'jar', artifactDigest: 'sha256:' + 'a'.repeat(64),
        historical: false,
        rowVersion: 1,
        retiredAt: null,
        retiredBy: null,
        retirementEvidence: null,
        repoUrl: 'https://git.example.internal/core-commerce/payment-gateway',
        commitSha: '9f4c2a1d8e3b7a05',
        branch: 'main',
        sourceProvider: 'gitlab',
        ingestSource: 'ci',
      },
    })
  }

  if (/^sboms\/\d+\/components$/.test(path)) {
    const comps: Component[] = [
      { id: 1, softwareId: 1, category: 'direct', kind: 'library', name: 'tls-parser', version: 'v1.4.2', purl: 'pkg:golang/github.com/acme/tls-parser@v1.4.2', identity: 'github.com/acme/tls-parser', release: '', matchVersion: 'v1.4.2', depth: 1 },
    ]
    return jsonResponse(pageOf(comps))
  }

  if (/^sboms\/\d+\/components\/\d+$/.test(path)) {
    return jsonResponse({
      id: 1, softwareId: 1, category: 'direct', kind: 'library', name: 'tls-parser', version: 'v1.4.2', purl: 'pkg:golang/github.com/acme/tls-parser@v1.4.2',
      identity: 'github.com/acme/tls-parser', release: '', matchVersion: 'v1.4.2', depth: 1, parents: 1, paths: [[{ id: 2, name: 'payment-gateway', version: 'v2.8.0' }]],
    })
  }

  if (/^articles\/\d+\/digest$/.test(path)) return jsonResponse(digestOf(ARTICLES.find(a => a.id === Number(path.split('/')[1]))))
  if (path === 'articles') return jsonResponse(pageOf(ARTICLES))
  if (path === 'watchlists') return jsonResponse(pageOf(WATCHLISTS))
  if (/^watchlists\/\d+$/.test(path)) return jsonResponse(WATCHLISTS[0])
  if (path === 'sources') return jsonResponse(pageOf(params.get('overdue') === 'true' ? SOURCES.filter(s => s.overdue) : SOURCES))
  if (/^sources\/\d+(\/\w+)?$/.test(path)) {
    const source = SOURCES.find(s => s.id === Number(path.split('/')[1]))
    if (!source) return jsonResponse({ code: 'not_found', message: '找不到資料' }, 404)
    if (path.endsWith('/runs')) return jsonResponse(pageOf(source.lastRun ? [source.lastRun] : []))
    if (path.endsWith('/sync')) {
      const at = new Date().toISOString()
      Object.assign(source, {
        lastAttempt: at, lastSuccess: at, coveredTo: at, nextRun: new Date(Date.now() + source.intervalMinutes * 60000).toISOString(),
        lastRun: { ...source.lastRun!, id: source.lastRun!.id + 10, startedAt: at, finishedAt: at, added: 0, revised: 0 },
      })
      return jsonResponse({ jobId: 700 + source.id }, 202)
    }
    const input = JSON.parse(bodyText ?? '{}') as Pick<Source, 'version' | 'enabled' | 'intervalMinutes'>
    if (input.version !== source.version) return jsonResponse({ code: 'conflict', message: '資料已更新，請重新整理' }, 409)
    Object.assign(source, { enabled: input.enabled, intervalMinutes: input.intervalMinutes, version: source.version + 1 })
    return jsonResponse({ id: source.id })
  }
  if (/^jobs\/\d+$/.test(path)) {
    const id = Number(path.split('/')[1])
    const at = new Date().toISOString()
    return jsonResponse({ id, kind: 'source.sync', state: 'succeeded', sourceId: id > 700 ? id - 700 : null, serviceId: null, attempts: 1, createdAt: at, startedAt: at, finishedAt: at, result: null, errorCode: null })
  }
  if (path === 'public/references') {
    return jsonResponse(pageOf([
      { id: 1, name: 'NVD', url: 'https://nvd.nist.gov/' },
      { id: 2, name: 'CISA KEV', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' },
    ]))
  }
  if (path === 'teams') return jsonResponse(pageOf(TEAMS.map(team => ({ ...team, version: 1 }))))
  if (path === 'teams/options') return jsonResponse(pageOf(TEAMS))
  if (path.startsWith('organization/')) return jsonResponse(pageOf(organizationOf(path.split('/')[1]!, params, user)))
  if (path === 'admin/accounts') return jsonResponse(pageOf(Object.values(DEMO_ACCOUNTS)))
  if (path === 'admin/credentials') return jsonResponse(pageOf([]))
  if (path === 'admin/ai') {
    const settings: AiSettings = {
      version: 1, mode: 'corgi', endpoint: 'https://corgi.example.internal', model: '', project: 'pointer', agent: 'demo-analyst', credentialId: null, dailyLimit: 200,
      usage: { started: 12, done: 12, waiting: 0, failed: 0, lastDone: hoursAgo(2), lastError: null }, test: null,
    }
    return jsonResponse(settings)
  }
  if (path === 'admin/code-analysis') return jsonResponse({ version: 1, mode: 'corgi', endpoint: 'https://corgi.example.internal', project: 'pointer', agent: 'code-usage-v2', credentialId: null, callbackCredentialId: null, timeoutSeconds: 120 })
  if (path === 'notification-settings') {
    const settings: Settings = { version: 1, mail: null, slackCredentialId: null, timeZone: 'Asia/Taipei', dailyAt: '09:00', weeklyAt: '09:00', weeklyDay: 1, nextDaily: daysFromNow(1), nextWeekly: daysFromNow(3), reminders: [] }
    return jsonResponse(settings)
  }
  if (path === 'notification-policies') {
    return jsonResponse(pageOf(POLICIES.map(({ inherited: _inherited, candidates: _candidates, ...policy }) => policy)))
  }
  if (path.startsWith('notification-policies/')) {
    const [, scope, number] = path.split('/')
    const id = Number(number)
    const index = POLICIES.findIndex(p => p.scope === scope && p.id === id)
    const policy = POLICIES[index] ?? inheritedPolicy(id)
    if (method === 'GET') return jsonResponse(policy)
    const input = JSON.parse(bodyText ?? '{}') as Omit<Policy, 'people'> & { accounts: number[] }
    if (input.version !== policy.version) return jsonResponse({ code: 'conflict', message: '資料已更新，請重新整理' }, 409)
    if (method === 'DELETE') {
      if (index >= 0) POLICIES.splice(index, 1)
      return jsonResponse({ id })
    }
    const saved: PolicyDetail = {
      ...policy, version: policy.version + 1, inherited: false, mail: input.mail, mailboxes: input.mailboxes, slackChannel: input.slackChannel, popups: input.popups,
      people: policy.candidates.length ? policy.candidates.filter(c => input.accounts.includes(c.id)) : policy.people,
    }
    if (index >= 0) POLICIES[index] = saved
    else POLICIES.push(saved)
    return jsonResponse({ id })
  }
  if (path === 'deliveries') return jsonResponse(pageOf([DELIVERY]))
  if (/^deliveries\/\d+$/.test(path)) {
    const detail: DeliveryDetail = { ...DELIVERY, tries: [{ number: 1, startedAt: DELIVERY.createdAt, finishedAt: DELIVERY.finishedAt, result: 'sent', error: null, startedBy: null }] }
    return jsonResponse(detail)
  }
  if (path === 'recovery') {
    const recovery: Recovery = {
      backup: { id: 1, file: 'pointer-demo.dump', state: 'succeeded', startedAt: hoursAgo(12), finishedAt: hoursAgo(12), size: 48_000_000, digest: null },
      overdue: false, held: 0, recovery: null,
    }
    return jsonResponse(recovery)
  }
  if (path === 'admin/retention') {
    const retention: Retention = {
      version: 1, inventories: 90, articles: 30, digests: 180, alerts: 365, audit: 365, notifications: 90, runs: 30, nextRun: daysFromNow(1), sources: [], last: null,
    }
    return jsonResponse(retention)
  }
  if (path === 'admin/audit') {
    return jsonResponse(pageOf([
      { id: 2, actor: 'claire.sec', action: 'alert.acknowledge', target: '1', result: 'success', at: hoursAgo(3) },
      { id: 1, actor: 'alex.admin', action: 'session.create', target: '1', result: 'success', at: hoursAgo(5) },
    ]))
  }
  if (path === 'intelligence/imports' || path === 'intelligence/signers') return jsonResponse(pageOf([]))
  if (path === 'trust-reviews') return jsonResponse(pageOf([]))

  // No page leads here, because the lists before them hold nothing to open.
  if (/\/(comparison|ingest\/jobs\/\d+|imports\/\d+)$/.test(path)) return jsonResponse({ code: 'not_found', message: '找不到資料' }, 404)
  return jsonResponse({ items: [], nextCursor: null, total: 0 })
}

export function installDemoFetch(preview = false) {
  if (preview) previewIdentity = 'claire.sec'
  const nativeFetch = window.fetch.bind(window)
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    const parsed = new URL(rawUrl, window.location.origin)
    if (parsed.pathname.startsWith('/api/v1/')) {
      const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase()
      let bodyText: string | undefined
      if (typeof init?.body === 'string') bodyText = init.body
      return handleApiRequest(parsed, method, bodyText, new Headers(init?.headers).get('accept-language') ?? undefined)
    }
    return nativeFetch(input, init)
  }
}
