import 'vue-router'

declare module 'vue-router' {
  interface RouteMeta { section?: string; list?: string; admin?: Admin }
}
// Either administrator may open a page marked with 'any'.
export type Admin = boolean | 'any'
export type Section = { id: string; name: string; pages: { to: string; name: string; admin?: Admin }[] }

export const SIDEBAR_PREFERENCE_KEY = 'pointer.sidebar'
export type SidebarPreference = 'expanded' | 'compact'

// The first page of a section is where its name leads.
export const sections: Section[] = [
  { id: 'overview', name: '總覽', pages: [{ to: '/', name: '總覽' }] },
  { id: 'intelligence', name: '威脅情報', pages: [
    { to: '/news', name: '資安新聞' }, { to: '/daily', name: '每日情資' }, { to: '/vulnerabilities', name: '漏洞資料庫' }, { to: '/kev', name: '已知遭利用' },
    { to: '/watchlists', name: '關注清單' }, { to: '/intelligence', name: '原始文件' }, { to: '/sources', name: '情資來源' }, { to: '/imports', name: '離線匯入' },
  ] },
  { id: 'inventory', name: '軟體資產', pages: [{ to: '/services', name: '專案與服務' }, { to: '/components', name: '元件' }] },
  { id: 'alerts', name: '告警與處理', pages: [{ to: '/alerts', name: '告警' }, { to: '/assessments', name: '風險判定' }] },
  { id: 'notifications', name: '通知中心', pages: [{ to: '/notifications', name: '通知' }, { to: '/notification-policies', name: '收件設定' }] },
  { id: 'administration', name: '系統管理', pages: [
    { to: '/accounts', name: '團隊與帳號', admin: true }, { to: '/integrations', name: '整合憑證', admin: true },
    { to: '/notification-settings', name: '通知設定', admin: true }, { to: '/ai', name: 'AI 助理', admin: true },
    { to: '/code-analysis', name: '程式碼分析代理', admin: true }, { to: '/deliveries', name: '派送紀錄', admin: true },
    { to: '/recovery', name: '備份與復原', admin: true }, { to: '/retention', name: '資料保存', admin: 'any' }, { to: '/audit', name: '稽核紀錄', admin: true },
  ] },
]

export function visibleSections(admits: (admin?: Admin) => boolean | undefined): Section[] {
  return sections
    .map(s => ({ ...s, pages: s.pages.filter(p => admits(p.admin)) }))
    .filter(s => s.pages.length > 0)
}

export function isPageActive(to: string, path: string, listMeta?: string): 'page' | 'true' | undefined {
  if (path === to) return 'page'
  if (path.startsWith(to + '/') || listMeta === to) return 'true'
  return undefined
}
