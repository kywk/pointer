import { labelMap, t } from './i18n'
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
export const backupStates: Record<string, string> = labelMap({ running: 'administration.backingUp', succeeded: 'administration.succeeded', failed: 'administration.failed', restored: 'administration.usedForThisRestore' })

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
  { name: 'inventories', get label() { return t('administration.historicalSBOMs') }, min: 30 }, { name: 'articles', get label() { return t('administration.articleText') }, min: 1 }, { name: 'digests', get label() { return t('administration.articleTitlesLinksAndAi') }, min: 30 },
  { name: 'alerts', get label() { return t('administration.closedAlertsFromClosure') }, min: 90 }, { name: 'audit', get label() { return t('administration.auditLog') }, min: 90 }, { name: 'notifications', get label() { return t('administration.notificationsAndDeliveryLog') }, min: 30 },
  { name: 'runs', get label() { return t('administration.sourceAndMatchingRuns') }, min: 7 },
]
export const keptReasons: Record<string, string> = labelMap({ hold: 'administration.auditHold', deployed: 'administration.stillDeployed', alert: 'administration.alertOpen', latest: 'administration.latestSbom' })
export function removedText(r: Removed) {
  const parts = [
    r.inventories && t('administration.sbom', { inventories: r.inventories }), r.texts && t('administration.articleText2', { texts: r.texts }), r.articles && t('administration.article', { articles: r.articles }), r.digests && t('administration.summary', { digests: r.digests }),
    r.alerts && t('administration.alert', { alerts: r.alerts }), r.notifications && t('administration.notification', { notifications: r.notifications }), r.audit && t('administration.auditEntry', { audit: r.audit }), r.runs && t('administration.run', { runs: r.runs }),
  ].filter(Boolean)
  return parts.length ? t('administration.removed', { list: parts.join(t('common.separator')) }) : t('administration.nothingToRemove')
}
