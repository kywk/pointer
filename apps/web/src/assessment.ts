import { labelMap, t } from './i18n'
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

export const rematchFailed = () => t('alerts.theConclusionWasSavedBut')
export const verdicts: Record<string, string> = labelMap({
  confirmed: 'alerts.confirmedMatch', suspected: 'alerts.suspectedMatch', not_affected: 'alerts.notAffected', undetermined: 'alerts.undetermined',
})
export const urgencies: Record<string, string> = { get immediate() { return t('alerts.immediate') }, get daily() { return t('alerts.dailyDigest') }, get watch() { return t('alerts.watch') }, none: '' }
const reasons: Record<string, string> = labelMap({
  version_in_range: 'alerts.theVersionIsWithinThe', version_fixed: 'alerts.theVersionAlreadyContainsThe', version_excluded: 'alerts.theVersionIsOutsideThe',
  source_conflict: 'alerts.trustedSourcesContradictEachOther', platform_condition: 'alerts.theAdvisoryHasPlatformOr',
  identity_uncertain: 'alerts.onlyTheProductNameOr', missing_version: 'alerts.theSbomHasNoComparable',
  missing_release: 'alerts.theSbomDoesNotName', incomparable_version: 'alerts.theVersionFormatCannotBe',
  unlisted_version: 'alerts.theAdvisoryDoesNotCover', reviewed: 'alerts.reviewedByTheSecurityTeam',
  missing_identity: 'alerts.theComponentHasNoPackage', not_listed: 'alerts.theSbomDoesNotCover',
  no_dependency_graph: 'alerts.theSbomHasNoTraceable',
})
export const reasonText = (code: string) => reasons[code] ?? code
export const roles: Record<string, string> = labelMap({
  affected: 'alerts.listedAsAffected', unaffected: 'alerts.listedAsNotAffected', conditional: 'alerts.affectedWhenConditionsApply', unknown: 'alerts.notComparable',
  relay: 'alerts.citesTheSameOriginalAdvisory', score: 'alerts.severityScoreUsed', kev: 'alerts.knownExploited', review: 'alerts.manualReview',
})
export const closedReasons: Record<string, string> = labelMap({ replaced: 'alerts.replacedByANewerAssessment', no_longer_stated: 'alerts.trustedAdvisoriesNoLongerMention' })
