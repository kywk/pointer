import type { LocaleKey } from './zh-TW'
import { administration } from './en/administration'
import { alerts } from './en/alerts'
import { assets } from './en/assets'
import { common } from './en/common'
import { intelligence } from './en/intelligence'
import { notifications } from './en/notifications'
import { overview } from './en/overview'
import { shell } from './en/shell'

// Loaded on demand as one file, with the English of the server messages.
export { errors, issues } from './en/server'
export const en: Record<LocaleKey, string> = { ...administration, ...alerts, ...assets, ...common, ...intelligence, ...notifications, ...overview, ...shell }
