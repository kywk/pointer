import { shallowRef } from 'vue'
import { zhTW, type LocaleKey } from './locales/zh-TW'
import { en } from './locales/en'

export const LOCALE_STORAGE_KEY = 'pointer.locale'
export const SUPPORTED_LOCALES = ['zh-TW', 'en'] as const
export type Locale = (typeof SUPPORTED_LOCALES)[number]

const catalogs: Record<Locale, Record<LocaleKey, string>> = {
  'zh-TW': zhTW,
  en,
}

export function normalizeLocale(raw?: string | null): Locale {
  if (!raw) return 'zh-TW'
  const lower = raw.trim().toLowerCase()
  if (lower === 'en' || lower.startsWith('en-')) return 'en'
  return 'zh-TW'
}

function readStoredLocale(): Locale {
  if (typeof window === 'undefined') return 'zh-TW'
  try {
    const saved = window.localStorage.getItem(LOCALE_STORAGE_KEY)
    if (saved) return normalizeLocale(saved)
  } catch { /* Storage unavailable in restricted contexts. */ }
  return 'zh-TW'
}

function syncDocumentLang(value: Locale) {
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.lang = value
  }
}

export const locale = shallowRef<Locale>(readStoredLocale())
syncDocumentLang(locale.value)

export function setLocale(next: Locale) {
  const normalized = normalizeLocale(next)
  locale.value = normalized
  syncDocumentLang(normalized)
  if (typeof window !== 'undefined') {
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, normalized)
    } catch { /* Ignore storage quota/privacy errors. */ }
  }
}

export function toggleLocale() {
  setLocale(locale.value === 'zh-TW' ? 'en' : 'zh-TW')
}

export function t(key: LocaleKey, params?: Record<string, string | number>): string {
  const template = catalogs[locale.value][key] ?? catalogs['zh-TW'][key] ?? key
  if (!params) return template
  return template.replace(/\{(\w+)\}/g, (_, name: string) =>
    params[name] !== undefined ? String(params[name]) : `{${name}}`,
  )
}

export function useI18n() {
  return {
    locale,
    setLocale,
    toggleLocale,
    t,
    supportedLocales: SUPPORTED_LOCALES,
  }
}

export type { LocaleKey }
