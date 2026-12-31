import { shallowRef } from 'vue'
import { zhTW, type LocaleKey } from './locales/zh-TW'

export const SUPPORTED_LOCALES = ['zh-TW', 'en'] as const
export type Locale = (typeof SUPPORTED_LOCALES)[number]

// Chinese is part of the program. English is fetched when it is first wanted,
// and `locale` names it only once it is here, so no text is ever missing.
type English = typeof import('./locales/en')
let english: English | undefined
export const serverEnglish = () => english

// theme.js applies and keeps the language before the first paint. This only
// mirrors it. Without a page, as in tests, the value here stands alone.
type Shared = { readonly value: Locale; set(value: Locale): void }
const shared = () => typeof window === 'undefined' ? undefined : (window as { dogstackLocale?: Shared }).dogstackLocale

export const locale = shallowRef<Locale>('zh-TW')
export const localeFailed = shallowRef(false)

let latest = 0
// The last choice wins. After a failure the language on screen stays, and
// choosing English again tries again.
async function show(next: Locale): Promise<boolean> {
  const turn = ++latest
  localeFailed.value = false
  if (next === 'en' && !english) {
    try {
      english = await import('./locales/en')
    } catch {
      if (turn === latest) {
        localeFailed.value = true
        if (typeof document !== 'undefined') document.documentElement.lang = locale.value
      }
      return false
    }
    if (turn !== latest) return false
  }
  locale.value = next
  return true
}

const follow = () => show(shared()?.value ?? 'zh-TW')
// Settles once the kept language can be shown. The page is mounted after it.
export const localeReady = follow()
if (typeof window !== 'undefined') window.addEventListener('dogstack:locale', follow)

export async function setLocale(next: Locale) {
  if (await show(next)) shared()?.set(next)
}

const counts = new Intl.NumberFormat('en-US')

type Params = Record<string, string | number | null | undefined>

// Fills in {name}. In English, {name|one|other} picks the form that agrees with
// the number, and a number counted this way gets thousands separators.
export function fill(text: string, params: Params): string {
  return text.replace(/\{(\w+)(?:\|([^|}]*)\|([^}]*))?\}/g, (whole, name: string, one?: string, other?: string) => {
    if (!(name in params)) return whole
    const value = params[name] ?? ''
    if (one !== undefined) return Number(value) === 1 ? one : other!
    return typeof value === 'number' && text.includes(`{${name}|`) ? counts.format(value) : String(value)
  })
}

export const t = (key: LocaleKey, params: Params = {}) => fill((locale.value === 'en' ? english!.en : zhTW)[key], params)

// Names for codes. Each is looked up when read, so it follows the language.
export function labelMap<K extends string>(keys: Record<K, LocaleKey>): Record<K, string> {
  const names = {} as Record<K, string>
  for (const code of Object.keys(keys) as K[]) {
    Object.defineProperty(names, code, { enumerable: true, get: () => t(keys[code]) })
  }
  return names
}

export function useI18n() {
  return { locale, setLocale, t, supportedLocales: SUPPORTED_LOCALES }
}

export type { LocaleKey }
