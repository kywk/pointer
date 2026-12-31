import { labelMap, t } from './i18n'
export const artifactTypes = ['image', 'jar', 'war', 'archive', 'package', 'binary'] as const
export type Artifact = {
  artifactType: typeof artifactTypes[number] | null
  artifactDigest: string | null
  imageDigest: string | null
}
export type Coverage = { category: string; state: 'listed' | 'partial' | 'unknown'; count: number; gaps: { code: string; count?: number }[] }
export type IngestSource = 'manual' | 'husky' | 'ci'
export type IngestJob = { jobId: number; status: 'accepted' | 'processing' | 'completed' | 'failed'; errorCode?: string }
export type Sbom = {
  id: number; number: number; specVersion: string; digest: string; state: 'pending' | 'ready' | 'failed'; errorCode: string | null
  effective: boolean; components: number; coverage: Coverage[]; unlistedUnknown: number; createdAt: string
  createdBy: number | null; ingestTokenId: number | null; jobId: number | null; jobStatus: IngestJob['status'] | null
  service: { id: number; name: string }
  build: Artifact & {
    id: number; name: string; version: string; historical: boolean; rowVersion: number
    retiredAt: string | null; retiredBy: number | null; retirementEvidence: string | null
    repoUrl: string | null; commitSha: string | null; branch: string | null; sourceProvider: string | null
    ingestSource: IngestSource
  }
}
export type IngestToken = {
  id: number; serviceId: number; name: string; tokenPrefix: string; scopes: string[]
  createdBy: { id: number; name: string }; createdAt: string; expiresAt: string | null
  revokedAt: string | null; revokedBy: { id: number; name: string } | null
  lastUsedAt: string | null; version: number
}
export type CreatedIngestToken = IngestToken & { token: string }
export type Component = {
  id: number; softwareId: number; category: string; kind: string; name: string; version: string; purl: string | null; identity: string
  release: string; matchVersion: string; depth: number | null
}
export type Step = { id: number; name: string; version: string }

export const categories: Record<string, string> = labelMap({
  base_image: 'assets.containerBaseImage', os: 'assets.operatingSystemPackage', runtime: 'assets.runtime', direct: 'assets.directDependency', indirect: 'assets.indirectDependency',
  unlinked: 'assets.dependencyDataIncomplete', subject: 'assets.theApplicationItself',
})
const jobLabels = labelMap({ accepted: 'assets.importAccepted', processing: 'assets.processing', completed: 'assets.importComplete2', failed: 'assets.importFailed2' })
export function importLabel(sbom: Pick<Sbom, 'state' | 'jobStatus' | 'jobId'>) {
  const status = sbom.jobStatus ?? ({ pending: 'processing', ready: 'completed', failed: 'failed' } as const)[sbom.state]
  return sbom.jobId ? t('assets.importJob', { id: sbom.jobId, status: jobLabels[status] }) : jobLabels[status]
}
export const coverageStates: Record<string, string> = labelMap({ listed: 'assets.listed', partial: 'assets.partlyListed', unknown: 'assets.unknown' })
export const ingestSources: Record<string, string> = { get manual() { return t('assets.manualImport') }, husky: 'Husky CI/CD', get ci() { return t('assets.ciCdPush') } }
export const sourceProviders: Record<string, string> = {
  github: 'GitHub', gitlab: 'GitLab', gitea: 'Gitea', bitbucket: 'Bitbucket', azure_devops: 'Azure DevOps', get other() { return t('common.other') },
}
const gaps: Record<string, string> = labelMap({
  not_listed: 'assets.theSbomDoesNotCover', no_dependency_graph: 'assets.theSbomHasNoTraceable', missing_version: 'assets.noComparableVersion',
  missing_identity: 'assets.noPackageCoordinates2', missing_release: 'assets.noReleaseInformation',
  missing_source_package: 'assets.noSourcePackageNameVulnerabilities', unlinked_components: 'assets.notLinkedToTheApplication', declared_incomplete: 'assets.theGeneratorMarkedTheSbom',
  undeclared_dependencies: 'assets.doesNotSayWhetherThere',
})
export const gapText = (g: { code: string; count?: number }) => (gaps[g.code] ?? g.code) + (g.count ? t('assets.count', { count: g.count }) : '')
