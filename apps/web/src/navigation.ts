import 'vue-router'

declare module 'vue-router' {
  interface RouteMeta { section?: string; list?: string; keepPages?: boolean; admin?: Admin }
}
// Either administrator may open a page marked with 'any'.
export type Admin = boolean | 'any'
export type Section = { id: string; pages: { to: string; icon: string; admin?: Admin }[] }

export const SIDEBAR_PREFERENCE_KEY = 'pointer.sidebar'
export type SidebarPreference = 'expanded' | 'compact'

// The first page of a section is where its name leads.
export const sections: Section[] = [
  { id: 'overview', pages: [{ to: '/', icon: 'overview' }] },
  { id: 'intelligence', pages: [
    { to: '/news', icon: 'news' }, { to: '/daily', icon: 'calendar' }, { to: '/vulnerabilities', icon: 'database' }, { to: '/kev', icon: 'target' },
    { to: '/watchlists', icon: 'eye' }, { to: '/intelligence', icon: 'document' }, { to: '/sources', icon: 'feed' }, { to: '/imports', icon: 'upload' },
  ] },
  { id: 'inventory', pages: [{ to: '/services', icon: 'server' }, { to: '/components', icon: 'inventory' }] },
  { id: 'alerts', pages: [{ to: '/alerts', icon: 'alerts' }, { to: '/assessments', icon: 'checklist' }] },
  { id: 'notifications', pages: [{ to: '/notifications', icon: 'notifications' }, { to: '/notification-policies', icon: 'administration' }] },
  { id: 'administration', pages: [
    { to: '/accounts', icon: 'user', admin: true }, { to: '/integrations', icon: 'key', admin: true },
    { to: '/notification-settings', icon: 'notifications', admin: true }, { to: '/ai', icon: 'message', admin: true },
    { to: '/code-analysis', icon: 'code', admin: true }, { to: '/deliveries', icon: 'send', admin: true },
    { to: '/recovery', icon: 'history', admin: true }, { to: '/retention', icon: 'archive', admin: 'any' }, { to: '/audit', icon: 'list', admin: true },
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
