import { labelMap, locale, t } from './i18n'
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

export const providers = { get off() { return t('intelligence.disabled2') }, get openai() { return t('intelligence.openaiCompatibleApi') }, corgi: 'Corgi' }
export const threats: Record<string, string> = labelMap({
  exploitation: 'intelligence.activeExploitation', ransomware: 'intelligence.ransomware', malware: 'intelligence.malware', supply_chain: 'intelligence.supplyChainAttack', breach: 'intelligence.dataBreach',
  phishing: 'intelligence.phishingAndFraud', vulnerability: 'intelligence.vulnerabilityDisclosure', update: 'intelligence.securityUpdate', other: 'common.other',
})
const reasons: Record<string, string> = labelMap({
  ai_format: 'intelligence.theReplyIsNotIn', ai_citation: 'intelligence.theReplyDoesNotCite', ai_unsupported: 'intelligence.theReplyContainsVersionsOr', ai_refused: 'intelligence.theModelDeclinedTheRequest',
  ai_cut: 'intelligence.theReplyIsTooLong', ai_slow: 'intelligence.theAgentHasNotFinished', ai_paused: 'intelligence.theAgentIsPaused', ai_task: 'intelligence.theAgentReportedAFailure', ai_question: 'intelligence.theAgentAskedForMore',
  ai_gateway: 'intelligence.theAddressReturnedByThe', credential: 'intelligence.credentialRevoked', settings_changed: 'intelligence.settingsChanged',
  blocked_destination: 'intelligence.theAddressIsNotPublic',
})
export const providerReason = (code: string | null) =>
  !code ? '' : reasons[code] ?? (code.startsWith('http_') ? t('intelligence.theProviderRespondedWithHttp', { code: code.slice(5) }) : reasonOf(code))
// A day without a time zone. The browser must not move it.
export const dayName = (day: string) => new Date(day + 'T00:00').toLocaleDateString(locale.value, { year: 'numeric', month: 'long', day: 'numeric', weekday: 'short' })
