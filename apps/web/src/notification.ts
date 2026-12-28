import type { Named } from './session'
import type { Article, Vulnerability } from './reading'
import type { CodeUsageVerdict } from './codeUsage'
import { severityTier, type SeverityKey } from './severity'

export type Notice = {
  id: number; kind: string; vulnerability: { id: number; key: string } | null; urgency: string | null; score: number | null; kev: boolean
  hours: number | null; since: string | null; until: string | null; source: Named | null; channel: string | null
  watchlist: Named | null; items: number | null; held: number | null; createdAt: string
}
export type Received = Notice & { readAt: string | null; alerts: number }
export type AlertLine = {
  id: number; state: string; urgency: string; score: number | null; kev: boolean; openedAt: string; closedAt: string | null; acceptedUntil: string | null
  codeUsageVerdict: CodeUsageVerdict | null; severity: SeverityKey
  vulnerability: { id: number; key: string }; service: Named; environment: string | null; assignee: Named | null; event?: string
}
export type Digest = {
  opened: number; closed: number; unfinished: number; states: Record<string, number>
  fresh: AlertLine[]; pending: AlertLine[]; expiring: AlertLine[]
  trend: { from: string; to: string; opened: number; closed: number; unfinished: number }[]
  news: { id: number; key: string; title: string; kev: boolean; score: number | null }[]
}
export type NoticeDetail = Notice & { readAt: string | null; recipient: boolean; alerts: AlertLine[]; digest: Digest | null
  news: { vulnerabilities: Vulnerability[]; articles: Article[] } | null }

export const noticeKinds: Record<string, string> = {
  alert: '立即通報', reminder: '未接手提醒', daily: '每日摘要', weekly: '每週摘要', watch: '關注清單', warning: '情資預警', channel: '派送失敗', source: '來源逾期', matching: '比對失敗', backup: '備份逾期', recovery: '備份還原', test: '測試通知',
}
export const channels: Record<string, string> = { mail: '電子郵件', slack: 'Slack' }
// A popup shows this title too, so it holds nothing about services.
export function titleOf(n: Notice) {
  if (n.vulnerability) {
    const scoreText = n.score === null ? (n.kev ? 'CVSS 未評分' : '') : severityTier(n.score).text
    const facts = [n.kev ? '已遭利用' : '', scoreText].filter(Boolean).join('，')
    return (n.kind === 'reminder' ? '再次提醒 ' : '') + n.vulnerability.key + (facts ? '（' + facts + '）' : '')
  }
  if (n.kind === 'watch') return '關注清單「' + n.watchlist?.name + '」有 ' + n.items + ' 筆新情資'
  if (n.kind === 'warning') return '待確認情資預警（' + n.items + ' 則報導）'
  if (n.kind === 'recovery') return '系統已從備份還原，' + n.held + ' 筆通知待確認'
  if (n.kind === 'matching') return '風險比對失敗'
  if (n.kind === 'backup') return '資料庫備份逾期'
  if (n.source) return n.source.name + ' 逾期未更新'
  if (n.channel) return channels[n.channel] + ' 有通知未能送達'
  return noticeKinds[n.kind] ?? n.kind
}

export const events: Record<string, string> = {
  opened: '新發現', raised: '風險升級', scope_changed: '超出核准範圍', expired: '接受風險到期', waiting: '尚未接手', transferred: '由新的主要團隊接手',
}
export const audiences: Record<string, string> = { owners: '團隊負責人', team: '服務的一般收件人', security: '資安管理者', management: '管理階層群組' }
export const scopes: Record<string, string> = { team: '團隊', service: '服務', security: '資安團隊', management: '管理階層群組', system: '系統管理者' }

export type Policy = {
  scope: string; id: number; name: string | null; version: number; mail: boolean; mailboxes: string[]; slackChannel: string | null
  popups: boolean; people: Named[]; channels: { mail: boolean; slack: boolean }
}
export type PolicyDetail = Policy & { inherited: boolean; candidates: Named[] }

export type Settings = {
  version: number; mail: { host: string; port: number; security: string; username: string; sender: string; credentialId: number | null } | null
  slackCredentialId: number | null; timeZone: string; dailyAt: string; weeklyAt: string; weeklyDay: number
  nextDaily: string | null; nextWeekly: string | null; reminders: { hours: number; to: string }[]
}
export type Delivery = {
  id: number; version: number; notificationId: number; kind: string; vulnerability: string | null; channel: string; target: string; state: string
  attempts: number; nextAt: string | null; error: string | null; receipt: string | null; createdAt: string; finishedAt: string | null
}
export type DeliveryDetail = Delivery & {
  tries: { number: number; startedAt: string; finishedAt: string | null; result: string | null; error: string | null; startedBy: string | null }[]
}
export const deliveryStates: Record<string, string> = {
  pending: '等待派送', sending: '派送中', sent: '已送出', failed: '派送失敗', unknown: '結果未知', skipped: '已略過', held: '還原待確認',
}
const problems: Record<string, string> = {
  connect_failed: '無法連線', tls_failed: '無法建立加密連線', sign_in_failed: '帳號或密鑰遭拒', credential_missing: '憑證已撤銷或不存在', timeout: '連線逾時',
  connection_lost: '連線中斷', answer_lost: '已送出要求，但沒有收到回覆', interrupted: '派送程序中斷', channel_off: '管道已停用', no_longer_needed: '告警已結束或已有人接手',
  not_a_recipient: '收件設定已變更', channel_not_found: '找不到 Slack 頻道', not_in_channel: 'Slack 應用程式未加入頻道', invalid_auth: 'Slack 權杖無效', ratelimited: 'Slack 限制傳送頻率', restored: '從備份還原，無法確認是否已送出', recovery_skipped: '還原核對後決定不送',
}
export const problemOf = (code: string | null) =>
  !code ? '' : problems[code] ?? (code.startsWith('smtp_') ? '郵件伺服器回應 ' + code.slice(5) : code.startsWith('http_') ? '服務回應 HTTP ' + code.slice(5) : code)
