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

export const codeUsageLabels: Record<CodeUsageVerdict | 'unanalyzed', string> = {
  used: '確認使用',
  possibly_used: '疑似使用',
  not_used: '未發現使用',
  undetermined: '無法判定',
  pending: '分析中',
  unanalyzed: '尚未分析',
}

export const codeUsageIndividualOptions: CodeUsageFilterOption[] = [
  { value: 'used', label: '確認使用' },
  { value: 'possibly_used', label: '疑似使用' },
  { value: 'not_used', label: '未發現使用' },
  { value: 'undetermined', label: '無法判定' },
  { value: 'pending', label: '分析中' },
  { value: 'unanalyzed', label: '尚未分析' },
]

export const codeUsageFunnelGroupOptions: CodeUsageFilterOption[] = [
  { value: 'used,possibly_used', label: '實際用到（確認＋疑似）' },
  { value: 'not_used,undetermined,pending,unanalyzed', label: '未發現使用／待分析' },
]

export const codeUsageFilterOptions: CodeUsageFilterOption[] = [
  ...codeUsageIndividualOptions,
  ...codeUsageFunnelGroupOptions,
]

const failureReasons: Record<string, string> = {
  missing_coordinates: '缺少原始碼座標，無法派送受控分析代理',
  agent_off: '受控分析代理未啟用',
  agent_timeout: '受控分析代理分析逾時',
  agent_unauthorized: '受控分析代理無權限存取儲存庫',
  unsupported_language: '不支援的程式語言或建置系統',
  agent_failed: '受控分析代理執行失敗',
}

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
