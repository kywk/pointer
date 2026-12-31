import type { Artifact } from './inventory'
import { labelMap, t } from './i18n'
export type Environment = {
  id: number; name: string; production: boolean; state: 'partial' | 'confirmed' | 'unconfirmed'
  completeAt: string | null; updatedAt: string; conflicts: { code: string; builds: string[] }[]; versions: DeployedVersion[]
}
export type DeploymentMember = Artifact & { buildId: string; count: number | null; deployedAt: string | null }
export type DeployedVersion = DeploymentMember & {
  commitSha: string | null; status: 'running' | 'removal_reported'; observedAt: string
  reportId: number; version: string | null; historical: boolean; gap: string | null; sbomId: number | null
  risks: { immediate: number; daily: number; watch: number; suspected: number } | null
}
export type Report = {
  id: number; environment: string; source: 'cd' | 'manual'; kind: 'event' | 'snapshot'; action: string | null; complete: boolean
  externalId: string | null; observedAt: string; receivedAt: string; credentialId: number | null; accountId: number | null
  evidence: string | null; members: DeploymentMember[]
}

const conflicts: Record<string, string> = labelMap({
  same_time: 'assets.reportsForTheSameTime', manual_cd: 'assets.theManualRecordOmitsVersions', image_mismatch: 'assets.theSameBuildIdHas',
})
export const conflictText = (c: Environment['conflicts'][number]) => t('assets.codeJoin', { code: conflicts[c.code] ?? c.code, list: c.builds.join(t('common.separator')) })

export const stateNames: Record<Environment['state'], string> = labelMap({
  partial: 'assets.noCompleteSnapshot', confirmed: 'assets.basedOnACompleteSnapshot', unconfirmed: 'assets.deploymentNeedsConfirmation',
})
// Says what the evidence does not prove, so that nobody reads more into it.
export function stateText(e: Environment) {
  if (e.state === 'unconfirmed') return t('assets.deploymentEvidenceConflictsUntilA')
  if (e.state === 'partial') return t('assets.onlyPartialReportsHaveArrived')
  if (e.versions.some(v => Date.parse(v.observedAt) > Date.parse(e.completeAt!))) return t('assets.thereWereChangesAfterThe')
  return e.versions.length ? '' : t('assets.theSnapshotShowsNoRunning')
}
const gaps: Record<string, string> = labelMap({
  no_inventory: 'assets.noSbomWasFoundFor',
  digest_mismatch: 'assets.theRunningImageDiffersFrom',
  digest_unverified: 'assets.theSbomOrReportHas',
})
export const gapText = (code: string) => gaps[code] ?? code

export const actions: Record<string, string> = labelMap({ deploy: 'assets.deployment', rollback: 'assets.rollback', remove: 'assets.removal' })
export const kindText = (r: Report) => r.action ? t('assets.event', { action: actions[r.action] }) : r.complete ? t('assets.completeSnapshot') : t('assets.partialList')
