import { t } from './i18n'

export type SeverityKey = 'critical' | 'high' | 'medium' | 'low' | 'unscored'

export type SeverityTier = {
  key: SeverityKey
  label: string
  text: string
}

export function severityTier(score: number | null): SeverityTier {
  if (score === null || !Number.isFinite(score) || score <= 0) {
    return { key: 'unscored', label: t('severity.unscored'), text: t('severity.cvssUnscored') }
  }
  const formatted = score.toFixed(1)
  if (score >= 9.0) {
    const label = t('severity.critical')
    return { key: 'critical', label, text: `CVSS ${formatted} · ${label}` }
  }
  if (score >= 7.0) {
    const label = t('severity.high')
    return { key: 'high', label, text: `CVSS ${formatted} · ${label}` }
  }
  if (score >= 4.0) {
    const label = t('severity.medium')
    return { key: 'medium', label, text: `CVSS ${formatted} · ${label}` }
  }
  const label = t('severity.low')
  return { key: 'low', label, text: `CVSS ${formatted} · ${label}` }
}

export function isImmediate(score: number | null, kev = false): boolean {
  return kev || (score !== null && Number.isFinite(score) && score >= 9.0)
}
