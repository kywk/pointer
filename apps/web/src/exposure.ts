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
export const unassessed: Record<Exclude<CompareState, 'done'>, string> = {
  missing: '尚未匯入清冊，風險未評估', pending: '清冊比對中，風險尚未評估完成', failed: '比對失敗，風險判定可能不完整',
}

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

export const componentChanges: Record<string, string> = { changed: '版本變更', added: '新增', removed: '移除', unchanged: '未變更' }
export const vulnerabilityChanges: Record<string, string> = { introduced: '新增', unclear: '無法判定', remaining: '仍存在', fixed: '已修復' }
export const versionVerdicts: Record<string, string> = { confirmed: '受影響', suspected: '疑似受影響', none: '未命中', unknown: '版本範圍不明（未知）' }
export const buildText = (b: { name: string; version: string }) => b.version && b.version !== b.name ? b.version + '（建置 ' + b.name + '）' : '建置 ' + b.name
export const deployedText = (d: Deployed) => (d.count === null ? '數量未回報' : d.count + ' 個執行個體') + (d.status === 'removal_reported' ? '，已回報移除' : '')
export const runningText = (r: Running) => r.environment + ' ' + deployedText(r)
export const pathText = (path: Step[], last: { name: string; version: string }) => [...path, last].map(s => (s.name + ' ' + s.version).trim()).join(' → ')

// Says whether the deployment evidence supports that a repair has reached
// production. An inventory alone never proves it.
export function repairText(v: ComparedVulnerability, production: Production[]) {
  if (v.running.length) return '正式環境仍在運行受影響版本：' + v.running.map(r => r.environment + ' ' + buildText({ name: r.build, version: r.version }) + ' ' + deployedText(r)).join('、')
  if (!production.length) return '尚無正式環境部署紀錄，不能確認受影響版本是否仍在運行。'
  if (production.some(e => e.state !== 'confirmed')) return '正式環境缺少完整或一致的部署證據，不能確認受影響版本已退出。'
  if (v.unproven.length) return '正式環境運行的建置 ' + v.unproven.join('、') + ' 沒有足以判定的清冊或部分版本範圍不明，不能確認受影響版本已退出。'
  return '正式環境最新完整快照（' + production.map(e => e.name + ' ' + time(e.completeAt)).join('、') + '）沒有受影響版本。'
}
