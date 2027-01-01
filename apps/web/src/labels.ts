import { isSourceLocale, labelMap, locale, t } from './i18n'

// The source language writes dates in figures. Elsewhere the month has a name,
// because the order of day and month differs between countries.
const month = () => isSourceLocale() ? 'numeric' : 'short'
const two = () => isSourceLocale() ? 'numeric' : '2-digit'
const formatters = new Map<string, Intl.DateTimeFormat>()
function formatter(withTime: boolean) {
  const id = locale.value + withTime
  let found = formatters.get(id)
  if (!found) {
    found = new Intl.DateTimeFormat(locale.value, {
      year: 'numeric', month: month(), day: 'numeric',
      ...(withTime && { hour: two(), minute: two(), second: two(), hour12: false }),
    })
    formatters.set(id, found)
  }
  return found
}

function format(value: string, formatter: Intl.DateTimeFormat) {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? date.toString() : formatter.format(date)
}

export const time = (value?: string | null) => value ? format(value, formatter(true)) : t('common.noRecord')
export const day = (value?: string | null) => value ? format(value, formatter(false)) : t('common.unspecified')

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
