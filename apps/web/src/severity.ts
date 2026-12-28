export type SeverityKey = 'critical' | 'high' | 'medium' | 'low' | 'unscored'

export type SeverityTier = {
  key: SeverityKey
  label: string
  text: string
}

export function severityTier(score: number | null): SeverityTier {
  if (score === null || !Number.isFinite(score) || score <= 0) {
    return { key: 'unscored', label: '未評分', text: 'CVSS 未評分' }
  }
  const formatted = score.toFixed(1)
  if (score >= 9.0) {
    return { key: 'critical', label: '嚴重', text: `CVSS ${formatted} · 嚴重` }
  }
  if (score >= 7.0) {
    return { key: 'high', label: '重', text: `CVSS ${formatted} · 重` }
  }
  if (score >= 4.0) {
    return { key: 'medium', label: '中', text: `CVSS ${formatted} · 中` }
  }
  return { key: 'low', label: '輕', text: `CVSS ${formatted} · 輕` }
}

export function isImmediate(score: number | null, kev = false): boolean {
  return kev || (score !== null && Number.isFinite(score) && score >= 9.0)
}
