import { labelMap, t } from './i18n'
import type { Named } from './session'
import type { AlertLine } from './notification'
import type { Step } from './inventory'
import type { Environment } from './deployment'
import type { CodeUsageAssessment, SourceCoordinates } from './codeUsage'
import { time } from './labels'

type Build = Named & { version: string }
type Deployed = { count: number | null; status: 'running' | 'removal_reported' }
export type Running = Deployed & { environment: string; production: boolean }
export type Risk = { confirmed: number; suspected: number; score: number | null; kev: boolean }

// Only done allows the conclusion that no alert means no known risk.
export type CompareState = 'missing' | 'pending' | 'failed' | 'done'
export const unassessed: Record<Exclude<CompareState, 'done'>, string> = labelMap({
  missing: 'assets.noSbomImportedSoThe', pending: 'assets.sbomsAreBeingMatchedSo', failed: 'assets.matchingFailedSoAssessmentsMay',
})

export type Service = Named & {
  projectId: number; ownerId: number | null; version: number; canManage: boolean; canDeploy: boolean; canWork: boolean
  project: Named; team: Named | null; alerts: { immediate: number; other: number }; assessed: boolean; comparison: CompareState; running: string[] | null
}
export type Project = Named & { version: number; teamId: number; team: Named; services: number; alerts: Service['alerts']; comparison: CompareState }

export type ImpactHit = {
  assessmentId: number; verdict: string; reason: string; urgency: string; exempt: boolean; build: Build; sbomId: number; running: Running[]
  source: SourceCoordinates | null; codeUsage: CodeUsageAssessment | null
  component: Build & { softwareId: number; category: string }; path: Step[] | null; parents: number
}

export type Impact = {
  service: Named; project: Named; team: Named | null; canWork: boolean; alerts: AlertLine[]; total: number
  environments: (Named & Pick<Environment, 'production' | 'state' | 'completeAt'> & {
    versions: (Deployed & {
      build: string; version: string | null; verdict: 'confirmed' | 'suspected' | 'none' | 'unknown'
      reason: 'not_compared' | 'unlisted_version' | null
    })[]
  })[]
  hits: ImpactHit[]
}

export type TrendBuild = Build & {
  sbomId: number; importedAt: string; historical: boolean; running: Running[]
  critical: number; high: number; medium: number; low: number; unscored: number; suspected: number; kev: number
}
export type TrendWeek = { from: string; to: string; opened: number; closed: number; unfinished: number }
export type Trend = { builds: TrendBuild[]; weeks: TrendWeek[] }

export type ComparedSbom = {
  sbomId: number; number: number; createdAt: string; effective: boolean; components: number; judged: 'current' | 'frozen' | 'none'
  missing: string[]; build: Build; running: Running[]
}
type Production = Named & Pick<Environment, 'state' | 'completeAt'> & { versions: (Deployed & { build: string; version: string | null })[] }
export type Comparison = {
  from: ComparedSbom; to: ComparedSbom; production: Production[]
  components: Record<'added' | 'removed' | 'changed' | 'unchanged', number>
  vulnerabilities: Record<'introduced' | 'fixed' | 'remaining' | 'unclear', number>
}
export type ComparedComponent = Named & { package: string; change: keyof Comparison['components']; category: string; from: string[]; to: string[] }
type Side = { verdict: string; components: string[] } | null
export type ComparedVulnerability = {
  key: string; title: string | null; score: number | null; kev: boolean; change: keyof Comparison['vulnerabilities']; from: Side; to: Side
  running: (Deployed & { environment: string; build: string; version: string })[]; unproven: string[]; alert: { id: number; state: string } | null
}

export type Software = Named & Risk & { package: string | null; services: number; versions: number; sample: string[] }
export type SoftwareDetail = Software & {
  releases: { version: string; services: number; builds: number; production: number; confirmed: number; suspected: number }[]
  vulnerabilities: { key: string; title: string | null; verdict: string; score: number | null; kev: boolean; versions: string[]; services: number }[]
}
export type Occurrence = {
  id: number; version: string; category: string; service: Named; build: Build; sbomId: number; historical: boolean
  running: Running[]; path: Step[] | null; parents: number; risk: Risk
}
export type Dependency = Build & { category: string; leads: boolean; children: number; risk: Risk }

export const componentChanges: Record<string, string> = labelMap({ changed: 'assets.versionChanged', added: 'common.new', removed: 'assets.removed', unchanged: 'assets.unchanged' })
export const vulnerabilityChanges: Record<string, string> = labelMap({ introduced: 'common.new', unclear: 'assets.undetermined2', remaining: 'assets.remaining', fixed: 'assets.fixed' })
export const versionVerdicts: Record<string, string> = labelMap({ confirmed: 'common.affected', suspected: 'assets.suspected5', none: 'assets.noMatch', unknown: 'common.versionRangeUnclearUnknown' })
export const buildText = (b: { name: string; version: string }) => b.version && b.version !== b.name ? t('assets.build5', { version: b.version, build: b.name }) : t('assets.build6', { build: b.name })
export const deployedText = (d: Deployed) => (d.count === null ? t('assets.countNotReported') : t('assets.instance', { count: d.count })) + (d.status === 'removal_reported' ? t('assets.reportedAsRemoved') : '')
export const runningText = (r: Running) => r.environment + ' ' + deployedText(r)
export const pathText = (path: Step[], last: { name: string; version: string }) => [...path, last].map(s => (s.name + ' ' + s.version).trim()).join(' → ')

// Says whether the deployment evidence supports that a repair has reached
// production. An inventory alone never proves it.
export function repairText(v: ComparedVulnerability, production: Production[]) {
  if (v.running.length) return t('assets.productionStillRunsAffectedVersions', { list: v.running.map(r => r.environment + ' ' + buildText({ name: r.build, version: r.version }) + ' ' + deployedText(r)).join(t('common.separator')) })
  if (!production.length) return t('assets.thereAreNoProductionDeployment')
  if (production.some(e => e.state !== 'confirmed')) return t('assets.productionLacksCompleteOrConsistent')
  if (v.unproven.length) return t('assets.theBuildsRunningInProduction', { list: v.unproven.join(t('common.separator')) })
  return t('assets.theLatestCompleteProductionSnapshot', { list: production.map(e => e.name + ' ' + time(e.completeAt)).join(t('common.separator')) })
}
