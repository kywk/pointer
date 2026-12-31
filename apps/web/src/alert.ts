import { labelMap, t } from './i18n'
import type { Named } from './session'
import { urgencies } from './assessment'
import { time } from './labels'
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
export type Remediation = {
  id: number; source: string; effectiveAt: string; observedAt: string; recordedAt: string
  receivedAt: string; reportId: number; invalidatedAt: string | null; invalidReason: string | null
  details: {
    side: 'before' | 'after'; buildId: number; buildName: string; version: string; commitSha: string
    assessmentId: number; artifactType: string; artifactDigest: string
    revisionId: number; purl: string; componentVersion: string; reason: string
  }[]
}
export type Activity = {
  id: number; action: string; from: string | null; to: string | null; actor: Named | null; note: string | null; at: string
  detail: Record<string, unknown>
}

export const states: Record<string, string> = labelMap({
  open: 'alerts.new', acknowledged: 'alerts.acknowledged', working: 'alerts.inProgress', fixed: 'alerts.fixedWaitingForVerification', accepted: 'alerts.riskAccepted', review: 'alerts.reviewAgain',
  closed: 'alerts.verifiedAndClosed', excluded: 'alerts.notAffected', promoted: 'alerts.promotedToProductionAlert',
})
export const kinds: Record<string, string> = labelMap({ production: 'alerts.productionAlert', build: 'common.buildWarning' })
export const standings: Record<string, string> = { affected: '', get disputed() { return t('alerts.sourcesDisagreeWaitingForSecurity') }, get cleared() { return t('alerts.evidenceShowsNoAffectedVersions') } }
export const versionStates: Record<string, string> = labelMap({ affected: 'common.affected', exited: 'alerts.retired', excluded: 'alerts.notAffected' })
export const buttons: Record<string, string> = labelMap({
  acknowledge: 'alerts.acknowledge', start: 'alerts.startWork', fix: 'alerts.submitFix', resume: 'alerts.resumeWork', verify: 'alerts.verifyAndClose', exclude: 'alerts.closeAsNotAffected',
})
const blockers: Record<string, string> = labelMap({
  environment_demoted: 'alerts.environmentDemoted',
  no_instances: 'alerts.noInstances', incomplete_coordinates: 'alerts.incompleteCoordinates', missing_artifact: 'alerts.missingArtifact',
  unknown_deployment_time: 'alerts.unknownDeploymentTime', missing_component: 'alerts.missingComponent', no_exclusion: 'alerts.noExclusion',
  still_affected: 'alerts.affectedVersionsRemain', no_snapshot: 'alerts.thereIsNoCompleteSnapshot', deployment_conflict: 'alerts.deploymentEvidenceConflictsAndMust',
  no_inventory: 'alerts.theRunningVersionHasNo', digest_mismatch: 'alerts.theRunningImageDiffersFrom', suspected: 'alerts.theRunningVersionIsStill',
  digest_unverified: 'alerts.digestUnverified',
  unlisted_version: 'alerts.theRunningVersionIsOutside',
  not_compared: 'alerts.theSbomOfTheRunningVersionHas', not_listed: 'alerts.theSbomOfTheRunning',
})
export const blockerText = (b: AlertDetail['blockers'][number], kind: string) =>
  b.code === 'still_affected' && kind === 'build' ? t('alerts.thereIsNoEvidenceThat')
    : (blockers[b.code] ?? b.code) + (b.builds.length ? t('alerts.join', { list: b.builds.join(t('common.separator')) }) : '')

const actions: Record<string, string> = labelMap({
  environment_demoted: 'alerts.environmentDemoted',
  remediation_recorded: 'alerts.remediationRecorded', remediation_invalidated: 'alerts.remediationInvalidated',
  opened: 'alerts.confirmedMatchFound', evidence: 'alerts.affectedScopeChanged', affected_again: 'alerts.affectedVersionsFoundAgainMoved', scope_changed: 'alerts.versionsOutsideTheApprovedScope',
  rescored: 'alerts.scoreUpdated', raised: 'alerts.riskRaised', promoted: 'alerts.theBuildReachedProductionAnd', expired: 'alerts.riskAcceptanceExpired', assign: 'alerts.ownerAssigned', released: 'alerts.teamOrCollaborationChangedAnd', note: 'alerts.note',
  code_usage_downgraded: 'alerts.aPersonConfirmedTheCode',
  risk_requested: 'alerts.riskAcceptanceRequested', risk_approved: 'alerts.riskAcceptanceApproved', risk_rejected: 'alerts.riskAcceptanceRejected',
})
export const actionText = (a: Activity) => a.action === 'expired' && a.to === 'fixed' ? t('alerts.riskAcceptanceExpiredNoAffected') : actions[a.action] ?? buttons[a.action] ?? a.action

const names = (value: unknown) => Array.isArray(value) ? value.join(t('common.separator')) : ''
// Describes what changed, from the facts stored with the activity.
export function activityFacts({ detail }: Activity) {
  const facts: string[] = []
  for (const state of ['affected', 'exited', 'excluded']) if (names(detail[state])) facts.push(versionStates[state] + ' ' + names(detail[state]))
  if (detail.standing === 'disputed') facts.push(standings.disputed!)
  if (detail.kev === true) facts.push(t('alerts.addedToKev'))
  if (typeof detail.score === 'number') facts.push(severityTier(detail.score).text)
  if (typeof detail.urgency === 'string') facts.push(urgencies[detail.urgency] ?? '')
  if (typeof detail.assignee === 'string') facts.push(detail.assignee)
  if (typeof detail.expiresAt === 'string') facts.push(t('alerts.until2', { expiresAt: time(detail.expiresAt) }))
  if (detail.running && typeof detail.running === 'object') {
    const running = Object.entries(detail.running).map(([name, count]) => name + (count === null ? '' : ' × ' + count))
    facts.push(t('alerts.runningAtClosure', { list: running.join(t('common.separator')) || t('alerts.noVersions') }))
  }
  return facts.filter(Boolean).join(' · ')
}
