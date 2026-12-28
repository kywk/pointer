export type Coverage = { category: string; state: 'listed' | 'partial' | 'unknown'; count: number; gaps: { code: string; count?: number }[] }
export type Sbom = {
  id: number; number: number; specVersion: string; digest: string; state: 'pending' | 'ready' | 'failed'; errorCode: string | null
  effective: boolean; components: number; coverage: Coverage[]; unlistedUnknown: number; createdAt: string; createdBy: number; jobId: number | null
  service: { id: number; name: string }
  build: {
    id: number; name: string; version: string; imageDigest: string | null; historical: boolean; rowVersion: number
    retiredAt: string | null; retiredBy: number | null; retirementEvidence: string | null
  }
}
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
const gaps: Record<string, string> = {
  not_listed: '清冊未提供這類元件，不能視為安全', no_dependency_graph: '清冊沒有可追溯的相依關係', missing_version: '缺少可比對版本',
  missing_identity: '缺少套件座標', missing_release: '缺少發行版資訊',
  missing_source_package: '缺少來源套件名稱，可能漏列漏洞', unlinked_components: '未連到應用程式', declared_incomplete: '產生工具註明清冊不完整',
  undeclared_dependencies: '未說明是否還有相依套件',
}
export const gapText = (g: { code: string; count?: number }) => (gaps[g.code] ?? g.code) + (g.count ? ` ${g.count} 個` : '')
