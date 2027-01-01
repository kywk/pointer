import { labelMap } from './i18n'
import type { Named } from './session'
import type { AlertLine } from './notification'
import type { CompareState } from './exposure'
import type { Score } from './assessment'
import type { Span } from './spans'
import { severityTier } from './severity'

export type Vulnerability = {
  id: number; key: string; title: string | null; score: number | null; kev: boolean; confirmed: boolean; withdrawn: boolean
  publishedAt: string | null; updatedAt: string; notedAt: string; products: string[]; articles: number
}
export type Article = {
  id: number; title: string; excerpt: string; url: string; publishedAt: string | null; at: string; withdrawn: boolean; unconfirmed: boolean
  digest: { title: string; summary: string } | null // Written by the AI.
  source: Named & { trust: string }; vulnerabilities: { key: string; score: number | null; kev: boolean; confirmed: boolean }[]
}
export type VulnerabilityDetail = Vulnerability & {
  aliases: string[]; description: { text: string; documentId: number; source: string } | null
  exploitation: { documentId: number; listedAt: string | null; action: string | null; dueDate: string | null } | null
  affected: { package: string; release: string; otherwise: string; conditional: boolean; spans: Span[]; documentId: number; source: string; trust: string; fixed: string[] }[]
  documents: {
    id: number; kind: string; title: string; url: string; source: string; trust: string; publishedAt: string | null; modifiedAt: string | null
    withdrawn: boolean; origins: string[]; scores: (Score & { package: string | null })[]
  }[]
  history: { documentId: number; source: string; modifiedAt: string | null; fetchedAt: string; withdrawn: boolean; score: number | null; current: boolean }[]
  news: { id: number; title: string; source: string; trust: string; publishedAt: string | null; unconfirmed: boolean }[]
}
export type Term = { kind: string; value: string }
export type Watchlist = Named & {
  team: Named | null; severity: string | null; notify: boolean; version: number; canManage: boolean; createdAt: string; createdBy: Named; terms: Term[]
}

export type OverviewHealthIssue = {
  kind: 'comparison' | 'inventory' | 'source' | 'agent'
  severity: 'warning' | 'critical'
  code: string
  params?: Record<string, number>
  message: string
  target: string
}
export type OverviewHealth = {
  status: 'healthy' | 'warning' | 'critical'
  agentMode: 'off' | 'webhook' | 'corgi'
  agentUndetermined: number
  agentFailed: number
  issues: OverviewHealthIssue[]
}
export type OverviewFunnel = {
  publicMajor: number
  versionConfirmed: number
  used: number
  possiblyUsed: number
  codeUsed: number
  notUsed: number
  pendingAnalysis: number
}
export type OverviewSeverityBands = {
  total: number
  immediate: number
  critical: number
  high: number
  medium: number
  low: number
  unscored: number
}

export type Overview = {
  role: 'security' | 'team'
  health: OverviewHealth
  funnel: OverviewFunnel
  severityBands: OverviewSeverityBands
  alerts: { immediate: number; other: number; waiting: number; assigned: number; items: AlertLine[] }
  inventory: {
    services: number; missing: number; incomplete: number; assessed: boolean; comparison: CompareState
    items: { service: Named; build: string | null; version: string | null; sbomId: number | null; updatedAt: string | null; gaps: string[] }[]
  }
  unconfirmed: { total: number; items: Article[] }
  sources: { enabled: number; failing: number; overdue: (Named & { lastSuccess: string | null; failures: number })[]; latest: string | null
    offline: number; imported: string | null; collected: string | null }
  news: { kind: 'major' | 'related'; vulnerabilities: Vulnerability[]; articles: Article[] }
  teams: { team: Named | null; unfinished: number; immediate: number; waiting: number; accepted: number; before: number; oldest: string | null }[] | null
  expiring: { total: number; items: AlertLine[] } | null
  upgrades: {
    total: number
    items: { name: string; version: string; package: string; services: Named[]; vulnerabilities: number; unfixed: number; score: number | null; kev: boolean; target: string | null }[]
  } | null
  progress: { states: Record<string, number>; items: (AlertLine & { affected: string[]; exited: string[] })[] } | null
}

export const severities: Record<string, string> = labelMap({
  critical: 'intelligence.critical90OrHigher', high: 'intelligence.highOrHigherFrom7', medium: 'intelligence.mediumOrHigherFrom4', low: 'intelligence.lowOrHigherScored',
})
export const severityOf = (score: number | null) => severityTier(score).label
export const termKinds: Record<string, string> = labelMap({
  product: 'intelligence.product', package: 'intelligence.package', vendor: 'intelligence.vendor', keyword: 'intelligence.keyword', category: 'intelligence.technology', vulnerability: 'intelligence.vulnerabilityId',
})
export const techCategories: Record<string, string> = labelMap({
  operating_system: 'intelligence.operatingSystems', network: 'intelligence.networkDevicesAndVpn', web: 'intelligence.webAndApplicationFrameworks', runtime: 'intelligence.programmingLanguagesAndRuntimes', database: 'intelligence.databases',
  cloud: 'intelligence.containersAndCloud', browser: 'intelligence.browsers', identity: 'intelligence.authentication', collaboration: 'intelligence.emailAndCollaboration', supply_chain: 'intelligence.softwareSupplyChain',
})
export const termText = (t: Term) => termKinds[t.kind] + ' ' + (t.kind === 'category' ? techCategories[t.value] ?? t.value : t.value)
export const vulnerabilityPath = (key: string) => '/vulnerabilities/' + encodeURIComponent(key)
