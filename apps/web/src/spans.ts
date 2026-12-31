import { t } from './i18n'
export type Span = { exact?: string; from?: string; after?: string; before?: string; through?: string; status: string }

// Spells out a version range as an advisory states it.
export function spanText(s: Span) {
  const effect = s.status === 'affected' ? t('intelligence.affected') : t('intelligence.notAffected')
  if (s.exact) return s.exact + ' ' + effect
  const lower = s.after ? t('intelligence.after', { after: s.after }) : s.from && s.from !== '0' ? t('intelligence.from', { from: s.from }) : ''
  const upper = s.before ? t('intelligence.before', { before: s.before }) : s.through ? t('intelligence.upTo', { through: s.through }) : ''
  return ([lower, upper].filter(Boolean).join(t('intelligence.separator')) || t('intelligence.allVersions')) + ' ' + effect
}
