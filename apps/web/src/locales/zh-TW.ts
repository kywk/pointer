import { administration } from './zh-TW/administration'
import { alerts } from './zh-TW/alerts'
import { assets } from './zh-TW/assets'
import { common } from './zh-TW/common'
import { intelligence } from './zh-TW/intelligence'
import { notifications } from './zh-TW/notifications'
import { overview } from './zh-TW/overview'
import { shell } from './zh-TW/shell'

// One file for each area of the product. Every key exists in both languages.
export const zhTW = { ...administration, ...alerts, ...assets, ...common, ...intelligence, ...notifications, ...overview, ...shell }

export type LocaleKey = keyof typeof zhTW
