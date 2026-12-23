export type Environment = {
  id: number; name: string; production: boolean; state: 'partial' | 'confirmed' | 'unconfirmed'
  completeAt: string | null; updatedAt: string; conflicts: { code: string; builds: string[] }[]; versions: DeployedVersion[]
}
export type DeployedVersion = {
  buildId: string; imageDigest: string | null; count: number | null; status: 'running' | 'removal_reported'; observedAt: string
  reportId: number; version: string | null; historical: boolean; gap: string | null; sbomId: number | null
  risks: { immediate: number; daily: number; watch: number; suspected: number } | null
}
export type Report = {
  id: number; environment: string; source: 'cd' | 'manual'; kind: 'event' | 'snapshot'; action: string | null; complete: boolean
  externalId: string | null; observedAt: string; receivedAt: string; credentialId: number | null; accountId: number | null
  evidence: string | null; members: { buildId: string; imageDigest: string | null; count: number | null }[]
}

const conflicts: Record<string, string> = {
  same_time: '同一時間的回報互相矛盾', manual_cd: '手動紀錄未列出 CD 回報仍在運行的版本', image_mismatch: '同一建置識別碼出現不同的映像摘要',
}
export const conflictText = (c: Environment['conflicts'][number]) => (conflicts[c.code] ?? c.code) + '：' + c.builds.join('、')

export const stateNames: Record<Environment['state'], string> = {
  partial: '尚無完整快照', confirmed: '以完整快照為準', unconfirmed: '部署待確認',
}
// Says what the evidence does not prove, so that nobody reads more into it.
export function stateText(e: Environment) {
  if (e.state === 'unconfirmed') return '部署證據互相矛盾，收到較新的完整快照前，不能據此認定舊版已退出。'
  if (e.state === 'partial') return '目前只收到部分回報，可能還有其他版本在運行。'
  if (e.versions.some(v => Date.parse(v.observedAt) > Date.parse(e.completeAt!))) return '快照之後另有變動，其他版本是否退出需等下一份完整快照確認。'
  return e.versions.length ? '' : '快照顯示此環境沒有運行中的版本。'
}
const gaps: Record<string, string> = {
  no_inventory: '找不到這個建置的清冊，風險尚未評估，不能視為安全。',
  digest_mismatch: '運行中的映像與清冊登錄的映像不同，清冊可能不代表實際運行的內容。',
  digest_unverified: '清冊或回報缺少映像摘要，只依建置識別碼對應。',
}
export const gapText = (code: string) => gaps[code] ?? code

export const actions: Record<string, string> = { deploy: '部署', rollback: '回滾', remove: '移除' }
export const kindText = (r: Report) => r.action ? actions[r.action] + '事件' : r.complete ? '完整快照' : '部分清單'
