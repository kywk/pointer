import type { Named } from './session'
import type { Span } from './spans'
import type { Step } from './inventory'
import type { CodeUsageAssessment, CodeUsageVerdict } from './codeUsage'

export type Assessment = {
  id: number; verdict: string; reason: string; disputed: boolean; urgency: string; score: number | null; kev: boolean
  category: string; exempt: boolean; current: boolean; createdAt: string; sbomId: number
  codeUsageVerdict: CodeUsageVerdict | null
  service: Named; build: Named & { version: string }
  component: (Named & { version: string; purl: string | null }) | null
  vulnerability: { id: number; key: string } | null
}
export type Score = { base: number; cvss: string; vector: string; origin: string }
export type Evidence = {
  role: string; reason: string | null; package: string | null; span: Span | null; reviewId: number | null; score: Score | null
  document: {
    id: number; title: string; url: string; revision: number | null; modifiedAt: string | null; current: boolean
    source: string; trust: string; origins: string[]
  } | null
}
export type Review = { id: number; conclusion: string; rationale: string; reviewedBy: number; reviewedAt: string; applies: boolean }
export type AssessmentDetail = Assessment & {
  canWork: boolean; codeUsage: CodeUsageAssessment | null
  ruleVersion: number; supersededAt: string | null; closedReason: string | null; evidence: Evidence[]
  scores: (Score & { source: string; trust: string; package: string | null; documentId: number })[]
  history: Pick<AssessmentDetail, 'id' | 'verdict' | 'reason' | 'urgency' | 'score' | 'kev' | 'createdAt' | 'supersededAt' | 'closedReason'>[]
  reviews: Review[]; paths: Step[][]; parents: number
}

export const rematchFailed = '結論已保存，但重新比對失敗，系統會自動重試。'
export const verdicts: Record<string, string> = {
  confirmed: '確認命中', suspected: '疑似命中', not_affected: '確認不受影響', undetermined: '無法判定',
}
export const urgencies: Record<string, string> = { immediate: '立即處理', daily: '列入每日摘要', watch: '持續觀察', none: '' }
const reasons: Record<string, string> = {
  version_in_range: '版本落在公告的受影響範圍', version_fixed: '版本已包含公告所列的修正', version_excluded: '版本不在公告的受影響範圍',
  source_conflict: '可信來源對這個版本的說法互相矛盾，等待資安團隊覆核', platform_condition: '公告另有平台或設定條件，清冊無法證明是否符合',
  identity_uncertain: '只能以產品名稱或通用識別對應，無法確認是同一個套件', missing_version: '清冊缺少可比對的版本',
  missing_release: '清冊缺少作業系統發行版', incomparable_version: '版本格式無法與公告範圍比較',
  unlisted_version: '公告未涵蓋此版本，版本範圍不明（未知）', reviewed: '資安團隊已覆核',
  missing_identity: '元件缺少套件座標，無法對應公告', not_listed: '清冊未提供這類元件，不能視為安全',
  no_dependency_graph: '清冊沒有可追溯的相依關係，不能視為安全',
}
export const reasonText = (code: string) => reasons[code] ?? code
export const roles: Record<string, string> = {
  affected: '列為受影響', unaffected: '列為不受影響', conditional: '符合條件時受影響', unknown: '無法比較',
  relay: '轉述同一份原始公告，不另計', score: '採用的嚴重度評分', kev: '已知遭利用', review: '人工覆核',
}
export const closedReasons: Record<string, string> = { replaced: '有新的判定取代', no_longer_stated: '可信公告不再提及' }
