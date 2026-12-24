import type { Delivery } from './notification'
import type { Named } from './session'

export type BackupRun = { id: number; file: string; state: string; startedAt: string; finishedAt: string | null; size: number | null; digest: string | null }
export type Recovery = {
  backup: BackupRun | null; overdue: boolean; held: number
  recovery: { dataAt: string; stoppedAt: string | null; startedAt: string; resumed: number; outdated: number } | null
}
export type HeldDelivery = Delivery & {
  dueAt: string | null; obstacle: string | null
  decision: { decision: string; reason: string; evidence: string; decidedBy: string; decidedAt: string } | null
}
export const backupStates: Record<string, string> = { running: '備份中', succeeded: '成功', failed: '失敗', restored: '本次還原的來源' }

export type Limits = { inventories: number; articles: number; digests: number; alerts: number; audit: number; notifications: number; runs: number }
export type Removed = Omit<Limits, 'articles'> & { articles: number; texts: number; kept: Record<string, number> }
export type Retention = Limits & {
  version: number; nextRun: string; sources: { id: number; name: string; articles: number | null }[]
  last: { jobId: number; state: string; finishedAt: string | null; result: Removed | null } | null
}
export type Hold = {
  id: number; service: Named; build: { id: number; name: string; version: string } | null; reason: string; createdBy: string; createdAt: string
  expiresAt: string | null; releasedAt: string | null; releasedBy: string | null
}
export const limits: { name: keyof Limits; label: string; min: number }[] = [
  { name: 'inventories', label: '歷史清冊', min: 30 }, { name: 'articles', label: '新聞原文', min: 1 }, { name: 'digests', label: '新聞標題、連結與 AI 摘要', min: 30 },
  { name: 'alerts', label: '已結案告警（自結案起算）', min: 90 }, { name: 'audit', label: '稽核紀錄', min: 90 }, { name: 'notifications', label: '通知與派送紀錄', min: 30 },
  { name: 'runs', label: '來源與比對執行紀錄', min: 7 },
]
export const keptReasons: Record<string, string> = { hold: '稽核保留', deployed: '仍在部署', alert: '告警未結案', latest: '最新清冊' }
export function removedText(r: Removed) {
  const parts = [[r.inventories, '份清冊'], [r.texts, '篇新聞原文'], [r.articles, '則新聞'], [r.digests, '份摘要'], [r.alerts, '件告警'], [r.notifications, '則通知'], [r.audit, '筆稽核'], [r.runs, '筆執行紀錄']]
    .filter(([n]) => n).map(([n, unit]) => n + ' ' + unit)
  return parts.length ? '清除 ' + parts.join('、') : '沒有需要清除的資料'
}
