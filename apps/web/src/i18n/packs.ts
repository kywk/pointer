import type { Pack } from './dogstack-i18n'

// The default language comes with the program. Every other one is a file of its
// own, fetched when it is first wanted. A new language needs only its folder.
const bundled = import.meta.glob<Pack[string]>('../locales/zh-TW/*.json', { eager: true, import: 'default' })
const files = import.meta.glob<Pack[string]>(['../locales/*/*.json', '!**/zh-TW/*.json'], { import: 'default' })

const namespace = (path: string) => path.slice(path.lastIndexOf('/') + 1, -'.json'.length)

export const initial = {
  tag: 'zh-TW',
  pack: Object.fromEntries(Object.entries(bundled).map(([path, entries]) => [namespace(path), entries])) as Pack,
}

export async function load(tag: string): Promise<Pack> {
  const found = Object.entries(files).filter(([path]) => path.includes(`/locales/${tag}/`))
  return Object.fromEntries(await Promise.all(found.map(async ([path, read]) => [namespace(path), await read()] as const)))
}
