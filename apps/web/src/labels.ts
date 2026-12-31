import { labelMap, locale, t, type Locale } from './i18n'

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

export const documentKinds: Record<string, string> = labelMap({ vulnerability: 'ui.vulnerabilityAdvisory', kev: 'common.exploited', article: 'ui.newsAndArticles' })
export const sourceKinds: Record<string, string> = {
  get feed() { return t('ui.rssOrAtom') }, get osv() { return t('ui.osvDataset') }, cve: 'CVE List', nvd: 'NVD API', kev: 'CISA KEV',
}
export const runStates: Record<string, string> = labelMap({
  queued: 'ui.queued', running: 'ui.running', succeeded: 'ui.succeeded', partial: 'ui.partlyFailed', failed: 'ui.failed',
})
const reasons: Record<string, string> = labelMap({
  blocked_destination: 'ui.theDestinationIsNotAn', unapproved_redirect: 'ui.theSourceRedirectedToA', too_large: 'ui.theContentIsTooLarge',
  invalid_format: 'ui.theContentFormatIsNot', unexpected_shrink: 'ui.theNumberOfRecordsDropped', timeout: 'ui.theConnectionTimedOut', network: 'ui.couldNotConnect',
  storage: 'ui.notEnoughTemporaryStorage', history_gap: 'ui.theChangeHistoryOfThe', interrupted: 'ui.thePreviousRunWasInterrupted', attempts_exhausted: 'ui.notFinishedAfterSeveralRetries', internal: 'ui.somethingWentWrongDuringProcessing', sbom_format: 'ui.theFileFormatIsNot',
})
export const reasonOf = (code?: string | null) =>
  !code ? '' : reasons[code] ?? (code.startsWith('http_') ? t('ui.theSourceRespondedWithHttp', { code: code.slice(5) }) : code)
