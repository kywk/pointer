export type Coverage = { category: string; state: 'listed' | 'partial' | 'unknown'; count: number; gaps: { code: string; count?: number }[] }
export type IngestSource = 'manual' | 'husky' | 'ci'
export type Sbom = {
  id: number; number: number; specVersion: string; digest: string; state: 'pending' | 'ready' | 'failed'; errorCode: string | null
  effective: boolean; components: number; coverage: Coverage[]; unlistedUnknown: number; createdAt: string
  createdBy: number | null; ingestTokenId: number | null; jobId: number | null
  service: { id: number; name: string }
  build: {
    id: number; name: string; version: string; imageDigest: string | null; historical: boolean; rowVersion: number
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

export const categories: Record<string, string> = {
  base_image: '容器基底映像', os: '作業系統套件', runtime: '執行環境', direct: '直接相依', indirect: '間接相依',
  unlinked: '相依資料不足', subject: '應用程式本身',
}
export const sbomStates: Record<string, string> = { pending: '處理中', ready: '匯入完成', failed: '匯入失敗' }
export const coverageStates: Record<string, string> = { listed: '已列出', partial: '部分列出', unknown: '未知' }
export const ingestSources: Record<string, string> = { manual: '手動匯入', husky: 'Husky CI/CD', ci: 'CI/CD 推送' }
export const sourceProviders: Record<string, string> = {
  github: 'GitHub', gitlab: 'GitLab', gitea: 'Gitea', bitbucket: 'Bitbucket', azure_devops: 'Azure DevOps', other: '其他',
}
const gaps: Record<string, string> = {
  not_listed: '清冊未提供這類元件，不能視為安全', no_dependency_graph: '清冊沒有可追溯的相依關係', missing_version: '缺少可比對版本',
  missing_identity: '缺少套件座標', missing_release: '缺少發行版資訊',
  missing_source_package: '缺少來源套件名稱，可能漏列漏洞', unlinked_components: '未連到應用程式', declared_incomplete: '產生工具註明清冊不完整',
  undeclared_dependencies: '未說明是否還有相依套件',
}
export const gapText = (g: { code: string; count?: number }) => (gaps[g.code] ?? g.code) + (g.count ? ` ${g.count} 個` : '')
