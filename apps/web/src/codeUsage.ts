import { labelMap, t } from './i18n'
import type { Named } from './session'
import type { Step } from './inventory'

export type CodeUsageVerdict = 'used' | 'possibly_used' | 'not_used' | 'undetermined' | 'pending'

export type SourceCoordinates = {
  repoUrl: string | null
  commitSha: string | null
  branch: string | null
  sourceProvider: 'github' | 'gitlab' | 'gitea' | 'bitbucket' | 'azure_devops' | 'other' | null
}

export type SurfaceCitation = {
  documentId: number
  revisionId: number
  number: number
  title: string
  url: string
  source: string
  trust: 'A' | 'B' | 'C'
}

export type VulnerableSurface = {
  id: number
  packageKey: string
  revision: number
  status: 'ready' | 'insufficient'
  summary: string
  affectedModules: string[]
  affectedSymbols: string[]
  requiredConditions: string
  citations: SurfaceCitation[]
  provider: 'openai' | 'corgi'
  generator: string
  confidence: number | null
  generatedAt: string
}

export type SurfaceStatus = {
  state: 'off' | 'none' | 'waiting' | 'failed' | 'done'
  outdated: boolean
  items: VulnerableSurface[]
}

export type CallSite = {
  file: string
  line: number
  column?: number | null
  symbol?: string
  snippet?: string
  kind?: 'direct_call' | 'indirect_call' | 'reflection' | 'config' | 'import' | 'other'
}

export type EvidenceChainItem = {
  dependencyPath: Step[]
  callSites: CallSite[]
}

export type CodeUsageAssessment = {
  id: number
  assessmentId: number
  verdict: CodeUsageVerdict
  confidence: number | null
  surfaceRevision: number
  surface: VulnerableSurface | null
  source: SourceCoordinates | null
  evidenceChain: EvidenceChainItem[]
  searchScope: string
  failureReason: string
  sourceHash: string
  cachedFromId: number | null
  triggerKind: 'auto' | 'manual'
  triggeredBy: Named | null
  reviewedBy: Named | null
  reviewedAt: string | null
  reviewConclusion: 'not_used' | 'used' | null
  reviewAction: 'exclude' | 'downgrade' | null
  reviewNote: string | null
  createdAt: string
  updatedAt: string
}

export type ReachabilitySettings = {
  version: number
  mode: 'off' | 'webhook' | 'corgi'
  endpoint: string
  project: string
  agent: string
  credentialId: number | null
  callbackCredentialId: number | null
  timeoutSeconds: number
}

export type CodeUsageFilterOption = { value: string; label: string }

export const codeUsageLabels: Record<CodeUsageVerdict | 'unanalyzed', string> = labelMap({
  used: 'alerts.used',
  possibly_used: 'alerts.possiblyUsed',
  not_used: 'alerts.noUseFound',
  undetermined: 'alerts.undetermined',
  pending: 'alerts.analyzing',
  unanalyzed: 'alerts.notAnalyzed',
})

export const codeUsageIndividualOptions: CodeUsageFilterOption[] = [
  { value: 'used', get label() { return t('alerts.used') } },
  { value: 'possibly_used', get label() { return t('alerts.possiblyUsed') } },
  { value: 'not_used', get label() { return t('alerts.noUseFound') } },
  { value: 'undetermined', get label() { return t('alerts.undetermined') } },
  { value: 'pending', get label() { return t('alerts.analyzing') } },
  { value: 'unanalyzed', get label() { return t('alerts.notAnalyzed') } },
]

export const codeUsageFunnelGroupOptions: CodeUsageFilterOption[] = [
  { value: 'used,possibly_used', get label() { return t('alerts.inUseUsedPossiblyUsed') } },
  { value: 'not_used,undetermined,pending,unanalyzed', get label() { return t('alerts.noUseFoundNotAnalyzed') } },
]

export const codeUsageFilterOptions: CodeUsageFilterOption[] = [
  ...codeUsageIndividualOptions,
  ...codeUsageFunnelGroupOptions,
]

const failureReasons: Record<string, string> = labelMap({
  missing_coordinates: 'alerts.noSourceCoordinatesSoThe',
  agent_off: 'alerts.theManagedAnalysisAgentIs',
  agent_timeout: 'alerts.theManagedAnalysisAgentTimed',
  agent_unauthorized: 'alerts.theManagedAnalysisAgentHas',
  unsupported_language: 'alerts.unsupportedProgrammingLanguageOrBuild',
  agent_failed: 'alerts.theManagedAnalysisAgentFailed',
})

export function failureReasonText(code?: string | null): string {
  if (!code) return ''
  return failureReasons[code] ?? code
}

export function codeUsageTone(verdict: CodeUsageVerdict | null | undefined): 'danger' | 'warn' | 'safe' | 'neutral' {
  switch (verdict) {
    case 'used':
      return 'danger'
    case 'possibly_used':
    case 'pending':
      return 'warn'
    case 'not_used':
      return 'safe'
    default:
      return 'neutral'
  }
}

export function codeUsageLabel(verdict: CodeUsageVerdict | null | undefined): string {
  return verdict ? codeUsageLabels[verdict] : codeUsageLabels.unanalyzed
}
