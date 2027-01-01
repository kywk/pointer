import { shallowRef } from 'vue'
import manifest from '../locales/manifest.json'
import { createI18n, type KeysOf, type Params } from './dogstack-i18n'
import { initial, load } from './packs'

// The keys of the source language. A key without an entry fails the type check.
type Source = {
  administration: typeof import('../locales/zh-TW/administration.json')
  alerts: typeof import('../locales/zh-TW/alerts.json')
  app: typeof import('../locales/zh-TW/app.json')
  assets: typeof import('../locales/zh-TW/assets.json')
  common: typeof import('../locales/zh-TW/common.json')
  confirm: typeof import('../locales/zh-TW/confirm.json')
  intelligence: typeof import('../locales/zh-TW/intelligence.json')
  list: typeof import('../locales/zh-TW/list.json')
  locale: typeof import('../locales/zh-TW/locale.json')
  login: typeof import('../locales/zh-TW/login.json')
  nav: typeof import('../locales/zh-TW/nav.json')
  notifications: typeof import('../locales/zh-TW/notifications.json')
  overview: typeof import('../locales/zh-TW/overview.json')
  page: typeof import('../locales/zh-TW/page.json')
  section: typeof import('../locales/zh-TW/section.json')
  severity: typeof import('../locales/zh-TW/severity.json')
  status: typeof import('../locales/zh-TW/status.json')
  theme: typeof import('../locales/zh-TW/theme.json')
  ui: typeof import('../locales/zh-TW/ui.json')
}
export type LocaleKey = KeysOf<Source>

const i18n = createI18n<LocaleKey>({ manifest, initial, load })

// theme.js keeps the choice. This mirrors the language whose text is here.
export const locale = shallowRef(i18n.locale)
export const localeFailed = shallowRef(false)
export const locales = i18n.locales
/** True while the page shows the language that the server writes. */
export const isSourceLocale = () => locale.value === manifest.source

i18n.subscribe(() => {
  locale.value = i18n.locale
  localeFailed.value = false
})
i18n.onError = () => { localeFailed.value = true }

// Settles once the kept language can be shown. The page is mounted after it.
export const localeReady = i18n.start()

// The last choice wins. After a failure the language on screen stays, and
// choosing the other one again tries again.
export async function setLocale(tag: string) {
  localeFailed.value = false
  try {
    await i18n.set(tag)
  } catch {
    localeFailed.value = true
  }
}

// Reading `locale` makes whatever shows the text follow the language.
export const t = (key: LocaleKey, params?: Params) => (void locale.value, i18n.t(key, params))

/** Text that the server wrote, in the language of the page if its code is known. */
export const serverText = (code: string | null | undefined, params: Params | undefined, original: string) =>
  (void locale.value, i18n.server(code, params, original))

// Names for codes. Each is looked up when read, so it follows the language.
export function labelMap<K extends string>(keys: Record<K, LocaleKey>): Record<K, string> {
  const names = {} as Record<K, string>
  for (const code of Object.keys(keys) as K[]) {
    Object.defineProperty(names, code, { enumerable: true, get: () => t(keys[code]) })
  }
  return names
}
