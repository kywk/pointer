import { labelMap, t } from './i18n'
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

export const noticeKinds: Record<string, string> = labelMap({
  alert: 'notifications.immediateNotification', reminder: 'notifications.reminder', daily: 'notifications.dailyDigest', weekly: 'notifications.weeklyDigest', watch: 'notifications.watchlist', warning: 'notifications.earlyWarning', channel: 'notifications.deliveryFailed', source: 'notifications.sourceOverdue', matching: 'notifications.matchingFailed', backup: 'notifications.backupOverdue', recovery: 'notifications.restoredFromBackup', test: 'notifications.testNotification',
})
export const channels: Record<string, string> = { get mail() { return t('notifications.email2') }, slack: 'Slack' }
// A popup shows this title too, so it holds nothing about services.
export function titleOf(n: Notice) {
  if (n.vulnerability) {
    const scoreText = n.score === null ? (n.kev ? t('common.cvssUnscored') : '') : severityTier(n.score).text
    const facts = [n.kev ? t('common.exploited') : '', scoreText].filter(Boolean).join(t('notifications.separator'))
    const name = facts ? t('notifications.keyFacts', { key: n.vulnerability.key, facts }) : n.vulnerability.key
    return n.kind === 'reminder' ? t('notifications.reminder2', { name }) : name
  }
  if (n.kind === 'watch') return t('notifications.watchlistHasNewItem', { watchlistName: n.watchlist?.name, count: n.items })
  if (n.kind === 'warning') return t('notifications.earlyWarningUnconfirmedIntelArticle', { count: n.items })
  if (n.kind === 'recovery') return t('notifications.restoredFromABackupNotification', { count: n.held })
  if (n.kind === 'matching') return t('notifications.riskMatchingFailed')
  if (n.kind === 'backup') return t('notifications.databaseBackupOverdue')
  if (n.source) return t('notifications.isOverdueForAnUpdate', { sourceName: n.source.name })
  if (n.channel) return t('notifications.someNotificationsByWereNot', { channel: channels[n.channel] })
  return noticeKinds[n.kind] ?? n.kind
}

export const events: Record<string, string> = labelMap({
  opened: 'notifications.new', raised: 'notifications.riskRaised', scope_changed: 'notifications.outsideTheApprovedScope', expired: 'notifications.riskAcceptanceExpired', waiting: 'notifications.unacknowledged', transferred: 'notifications.takenOverByTheNew',
})
export const audiences: Record<string, string> = labelMap({ owners: 'notifications.teamLeads', team: 'notifications.regularRecipientsOfTheService', security: 'notifications.securityAdministrators', management: 'notifications.managementGroup' })
export const scopes: Record<string, string> = labelMap({ team: 'notifications.team', service: 'common.service', security: 'notifications.securityTeam', management: 'notifications.managementGroup', system: 'notifications.systemAdministrators' })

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
export const deliveryStates: Record<string, string> = labelMap({
  pending: 'notifications.queued', sending: 'notifications.sending', sent: 'notifications.sent', failed: 'notifications.deliveryFailed', unknown: 'notifications.resultUnknown', skipped: 'notifications.skipped', held: 'notifications.heldAfterRestore',
})
const problems: Record<string, string> = labelMap({
  connect_failed: 'notifications.couldNotConnect', tls_failed: 'notifications.anEncryptedConnectionCouldNot', sign_in_failed: 'notifications.theAccountOrSecretWas', credential_missing: 'notifications.theCredentialWasRevokedOr', timeout: 'notifications.theConnectionTimedOut',
  connection_lost: 'notifications.theConnectionWasLost', answer_lost: 'notifications.theRequestWasSentBut', interrupted: 'notifications.theDeliveryProcessWasInterrupted', channel_off: 'notifications.theChannelIsDisabled', no_longer_needed: 'notifications.theAlertIsClosedOr',
  not_a_recipient: 'notifications.theNotificationPolicyChanged', channel_not_found: 'notifications.theSlackChannelWasNot', not_in_channel: 'notifications.theSlackAppIsNot', invalid_auth: 'notifications.theSlackTokenIsNot', ratelimited: 'notifications.slackIsLimitingTheSending', restored: 'notifications.restoredFromABackupSo', recovery_skipped: 'notifications.skippedAfterTheRestoreReview',
})
export const problemOf = (code: string | null) =>
  !code ? '' : problems[code] ?? (code.startsWith('smtp_') ? t('notifications.theMailServerRespondedWith', { code: code.slice(5) }) : code.startsWith('http_') ? t('notifications.theServiceRespondedWithHttp', { code: code.slice(5) }) : code)
