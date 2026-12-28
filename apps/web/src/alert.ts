import type { Named } from './session'
import { urgencies } from './assessment'
import type { CodeUsageAssessment, CodeUsageVerdict, SourceCoordinates } from './codeUsage'
import { severityTier, type SeverityKey } from './severity'

export type AlertVersion = Named & { version: string; state: 'affected' | 'exited' | 'excluded' }
export type AlertItem = {
  id: number; kind: 'production' | 'build'; state: string; standing: 'affected' | 'disputed' | 'cleared'
  urgency: string; score: number | null; kev: boolean; version: number; openedAt: string; closedAt: string | null; acceptedUntil: string | null
  codeUsageVerdict: CodeUsageVerdict | null; severity?: SeverityKey
  service: Named; vulnerability: { id: number; key: string }; environment: (Named & { state: string; completeAt: string | null }) | null
  assignee: Named | null; pending: boolean; versions: AlertVersion[]
}
type Linked = { id: number; state: string; closedAt: string | null } | null
export type RiskRequest = {
  id: number; builds: string[]; rationale: string; expiresAt: string; requestedBy: Named; requestedAt: string
  decision: 'approved' | 'rejected' | 'withdrawn' | null; decidedBy: Named | null; decidedAt: string | null; reason: string | null
}
export type AlertDetail = Omit<AlertItem, 'versions'> & {
  canWork: boolean
  waitingSince: string | null; conflicts: { code: string; builds: string[] }[]; predecessor: Linked; successor: Linked
  requests: RiskRequest[]; blockers: { code: string; builds: string[] }[]; actions: string[]
  versions: (AlertVersion & {
    changedAt: string; sbomId: number | null; count: number | null; status: string | null
    source: SourceCoordinates | null
    assessment: { id: number; verdict: string; reason: string; component: string } | null
    codeUsage: CodeUsageAssessment | null
  })[]
}
export type Activity = {
  id: number; action: string; from: string | null; to: string | null; actor: Named | null; note: string | null; at: string
  detail: Record<string, unknown>
}

export const states: Record<string, string> = {
  open: '新發現', acknowledged: '已確認', working: '處理中', fixed: '已修復，待驗證', accepted: '接受風險', review: '重新審查',
  closed: '已驗證結案', excluded: '確認不受影響', promoted: '已轉為正式環境告警',
}
export const kinds: Record<string, string> = { production: '正式環境告警', build: '建置版本預警' }
export const standings: Record<string, string> = { affected: '', disputed: '來源爭議，待資安覆核', cleared: '證據顯示已無受影響版本' }
export const versionStates: Record<string, string> = { affected: '受影響', exited: '已退出', excluded: '確認不受影響' }
export const buttons: Record<string, string> = {
  acknowledge: '接手', start: '開始處理', fix: '提交修復', resume: '繼續處理', verify: '驗證結案', exclude: '以不受影響結案',
}
const blockers: Record<string, string> = {
  still_affected: '仍有受影響版本', no_snapshot: '尚無完整快照，無法證明舊版已退出', deployment_conflict: '部署證據互相矛盾，須先釐清',
  no_inventory: '運行中的版本沒有清冊', digest_mismatch: '運行中的映像與清冊登錄的不同', suspected: '運行中的版本仍為疑似命中，待資安覆核',
  unlisted_version: '運行中的版本不在公告涵蓋範圍內（版本範圍不明（未知）），不能視為已排除',
  not_compared: '運行中版本的清冊尚未完成比對', not_listed: '運行中版本的清冊未列出這類元件，不能視為已排除',
}
export const blockerText = (b: AlertDetail['blockers'][number], kind: string) =>
  b.code === 'still_affected' && kind === 'build' ? '尚無證據顯示這個建置已停止運行。請在清冊頁登錄停止運行證據'
    : (blockers[b.code] ?? b.code) + (b.builds.length ? '：' + b.builds.join('、') : '')

const actions: Record<string, string> = {
  opened: '發現確認命中', evidence: '受影響範圍改變', affected_again: '再次發現受影響版本，退回處理', scope_changed: '新增核准範圍以外的版本，需重新審查',
  rescored: '評分更新', raised: '風險升級', promoted: '建置已進入正式環境，改由正式環境告警追蹤', expired: '接受風險到期', assign: '指派負責人', released: '負責團隊或協作異動，原負責人已無處理權限', note: '備註',
  code_usage_downgraded: '人工確認未使用，已降級告警優先度',
  risk_requested: '申請接受風險', risk_approved: '核准接受風險', risk_rejected: '拒絕接受風險', ...buttons,
}
export const actionText = (a: Activity) => a.action === 'expired' && a.to === 'fixed' ? '接受風險到期，已無受影響版本' : actions[a.action] ?? a.action

const names = (value: unknown) => Array.isArray(value) ? value.join('、') : ''
// Describes what changed, from the facts stored with the activity.
export function activityFacts({ detail }: Activity) {
  const facts: string[] = []
  for (const state of ['affected', 'exited', 'excluded']) if (names(detail[state])) facts.push(versionStates[state] + ' ' + names(detail[state]))
  if (detail.standing === 'disputed') facts.push(standings.disputed!)
  if (detail.kev === true) facts.push('列入已知遭利用漏洞')
  if (typeof detail.score === 'number') facts.push(severityTier(detail.score).text)
  if (typeof detail.urgency === 'string') facts.push(urgencies[detail.urgency] ?? '')
  if (typeof detail.assignee === 'string') facts.push(detail.assignee)
  if (typeof detail.expiresAt === 'string') facts.push('期限 ' + new Date(detail.expiresAt).toLocaleString('zh-TW', { hour12: false }))
  if (detail.running && typeof detail.running === 'object') {
    const running = Object.entries(detail.running).map(([name, count]) => name + (count === null ? '' : ' × ' + count))
    facts.push('結案時運行 ' + (running.join('、') || '沒有任何版本'))
  }
  return facts.filter(Boolean).join(' · ')
}
