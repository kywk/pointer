import { locale, serverText } from './i18n'
import type { Params } from './i18n/dogstack-i18n'

type Values = Record<string, string | number | string[]>
export type Problem = { code: string; message: string; reason?: string; params?: Values }

// A list reads as one in the language of the page.
function readable(values: Values = {}): Params {
  return Object.fromEntries(Object.entries(values).map(([name, value]) =>
    [name, Array.isArray(value) ? new Intl.ListFormat(locale.value).format(value) : value]))
}

// One code can stand for several reasons. The exact one is tried first, then
// the code, and the words of the server remain if neither is known.
export const errorText = ({ code, message, reason, params }: Problem) =>
  serverText(reason, readable(params), serverText(code, readable(params), message))

export const issueText = ({ code, params, message }: Problem) => serverText(code, readable(params), message)
