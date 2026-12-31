import 'vue-router'

declare module 'vue-router' {
  interface RouteMeta { section?: string; list?: string; keepPages?: boolean; admin?: Admin }
}
// Either administrator may open a page marked with 'any'.
export type Admin = boolean | 'any'
export type Section = { id: string; name: string; pages: { to: string; name: string; icon: string; admin?: Admin }[] }

export const SIDEBAR_PREFERENCE_KEY = 'pointer.sidebar'
export type SidebarPreference = 'expanded' | 'compact'

// The first page of a section is where its name leads.
export const sections: Section[] = [
  { id: 'overview', name: '總覽', pages: [{ to: '/', name: '總覽', icon: 'overview' }] },
  { id: 'intelligence', name: '威脅情報', pages: [
    { to: '/news', name: '資安新聞', icon: 'news' }, { to: '/daily', name: '每日情資', icon: 'calendar' }, { to: '/vulnerabilities', name: '漏洞資料庫', icon: 'database' }, { to: '/kev', name: '已知遭利用', icon: 'target' },
    { to: '/watchlists', name: '關注清單', icon: 'eye' }, { to: '/intelligence', name: '原始文件', icon: 'document' }, { to: '/sources', name: '情資來源', icon: 'feed' }, { to: '/imports', name: '離線匯入', icon: 'upload' },
  ] },
  { id: 'inventory', name: '軟體資產', pages: [{ to: '/services', name: '專案與服務', icon: 'server' }, { to: '/components', name: '元件', icon: 'inventory' }] },
  { id: 'alerts', name: '告警與處理', pages: [{ to: '/alerts', name: '告警', icon: 'alerts' }, { to: '/assessments', name: '風險判定', icon: 'checklist' }] },
  { id: 'notifications', name: '通知中心', pages: [{ to: '/notifications', name: '通知', icon: 'notifications' }, { to: '/notification-policies', name: '收件設定', icon: 'administration' }] },
  { id: 'administration', name: '系統管理', pages: [
    { to: '/accounts', name: '團隊與帳號', icon: 'user', admin: true }, { to: '/integrations', name: '整合憑證', icon: 'key', admin: true },
    { to: '/notification-settings', name: '通知設定', icon: 'notifications', admin: true }, { to: '/ai', name: 'AI 助理', icon: 'message', admin: true },
    { to: '/code-analysis', name: '程式碼分析代理', icon: 'code', admin: true }, { to: '/deliveries', name: '派送紀錄', icon: 'send', admin: true },
    { to: '/recovery', name: '備份與復原', icon: 'history', admin: true }, { to: '/retention', name: '資料保存', icon: 'archive', admin: 'any' }, { to: '/audit', name: '稽核紀錄', icon: 'list', admin: true },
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
