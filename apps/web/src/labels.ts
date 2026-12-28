import { locale, t, type Locale } from './i18n'

const dateTimeFormatters: Record<Locale, Intl.DateTimeFormat> = {
  'zh-TW': new Intl.DateTimeFormat('zh-TW', {
    year: 'numeric', month: 'numeric', day: 'numeric',
    hour: 'numeric', minute: 'numeric', second: 'numeric', hour12: false,
  }),
  en: new Intl.DateTimeFormat('en-US', {
    year: 'numeric', month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
  }),
}
const dateOnlyFormatters: Record<Locale, Intl.DateTimeFormat> = {
  'zh-TW': new Intl.DateTimeFormat('zh-TW'),
  en: new Intl.DateTimeFormat('en-US', { year: 'numeric', month: 'short', day: 'numeric' }),
}

function format(value: string, formatter: Intl.DateTimeFormat) {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? date.toString() : formatter.format(date)
}

export const time = (value?: string | null) => value ? format(value, dateTimeFormatters[locale.value]) : t('common.noRecord')
export const day = (value?: string | null) => value ? format(value, dateOnlyFormatters[locale.value]) : t('common.unspecified')

export const documentKinds: Record<string, string> = { vulnerability: '漏洞公告', kev: '已遭利用', article: '新聞與文章' }
export const sourceKinds: Record<string, string> = {
  feed: 'RSS 或 Atom', osv: 'OSV 資料集', cve: 'CVE List', nvd: 'NVD API', kev: 'CISA KEV',
}
export const runStates: Record<string, string> = {
  queued: '等待中', running: '執行中', succeeded: '成功', partial: '部分失敗', failed: '失敗',
}
const reasons: Record<string, string> = {
  blocked_destination: '目的地不是核准的公開位址', unapproved_redirect: '來源轉向未核准的網站', too_large: '內容超過大小上限',
  invalid_format: '內容格式不符', unexpected_shrink: '資料筆數異常減少，已保留原資料', timeout: '連線逾時', network: '無法連線',
  storage: '暫存空間不足', history_gap: '來源的變更紀錄已缺少一段期間', interrupted: '前次執行中斷', attempts_exhausted: '多次重試後仍未完成', internal: '處理時發生錯誤', sbom_format: '檔案格式不符',
}
export const reasonOf = (code?: string | null) =>
  !code ? '' : reasons[code] ?? (code.startsWith('http_') ? '來源回應 HTTP ' + code.slice(5) : code)
