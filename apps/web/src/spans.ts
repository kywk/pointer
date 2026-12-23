export type Span = { exact?: string; from?: string; after?: string; before?: string; through?: string; status: string }

// Spells out a version range as an advisory states it.
export function spanText(s: Span) {
  const effect = s.status === 'affected' ? '受影響' : '不受影響'
  if (s.exact) return s.exact + ' ' + effect
  const lower = s.after ? '晚於 ' + s.after : s.from && s.from !== '0' ? s.from + ' 起' : ''
  const upper = s.before ? '早於 ' + s.before : s.through ? '至 ' + s.through + ' 止' : ''
  return ([lower, upper].filter(Boolean).join('，') || '所有版本') + ' ' + effect
}
