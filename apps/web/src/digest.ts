import type { Named } from './session'
import { reasonOf } from './labels'

export type PublicDigest = {
  id: number; day: string | null; title: string; summary: string; threat: string | null; technologies: string[]
  points: { title: string; text: string; sources: number[] }[]
  generator: { mode: 'openai' | 'corgi'; name: string }; createdAt: string
  sources: {
    number: number; documentId: number; kind: string; title: string; url: string; source: string; trust: string
    publishedAt: string | null; withdrawn: boolean; cited: boolean
  }[]
}
export type DigestStatus = {
  state: 'off' | 'none' | 'waiting' | 'failed' | 'done'; outdated: boolean; digest: PublicDigest | null
  fixes: { key: string; package: string; release: string; versions: string[] }[]
}
export type DailyDigest = { id: number; day: string; title: string; summary: string; createdAt: string }
export type Provider = { mode: 'off' | 'openai' | 'corgi'; endpoint: string; model: string; project: string; agent: string; credentialId: number | null; dailyLimit: number }
export type AiSettings = Provider & {
  version: number
  usage: { started: number; done: number; waiting: number; failed: number; lastDone: string | null; lastError: string | null }
  test: { id: number; state: 'waiting' | 'failed' | 'done'; title: string | null; summary: string | null; error: string | null; createdAt: string; finishedAt: string | null } | null
}
export type Credential = Named & { kind: string; revokedAt: string | null }

export const providers = { off: '停用', openai: 'OpenAI 相容 API', corgi: 'Corgi' }
export const threats: Record<string, string> = {
  exploitation: '攻擊進行中', ransomware: '勒索軟體', malware: '惡意程式', supply_chain: '供應鏈攻擊', breach: '資料外洩',
  phishing: '釣魚與詐騙', vulnerability: '漏洞揭露', update: '安全更新', other: '其他',
}
const reasons: Record<string, string> = {
  ai_format: '回覆不是要求的格式', ai_citation: '回覆沒有註明來源', ai_unsupported: '回覆含有來源沒有的版本或編號', ai_refused: '模型拒絕處理',
  ai_cut: '回覆超過長度上限', ai_slow: '代理尚未完成', ai_paused: '代理暫停服務', ai_task: '代理回報失敗', ai_question: '代理要求補充資料',
  ai_gateway: '閘道回傳的位址與設定不符', credential: '憑證已撤銷', settings_changed: '設定已變更',
  blocked_destination: '位址不公開，且未列入 SOURCE_INTERNAL_HOSTS',
}
export const providerReason = (code: string | null) =>
  !code ? '' : reasons[code] ?? (code.startsWith('http_') ? '供應端回應 HTTP ' + code.slice(5) : reasonOf(code))
// A day without a time zone. The browser must not move it.
export const dayName = (day: string) => new Date(day + 'T00:00').toLocaleDateString('zh-TW', { year: 'numeric', month: 'long', day: 'numeric', weekday: 'short' })
