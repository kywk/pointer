import { defineStore } from 'pinia'
import { computed, shallowRef } from 'vue'

export type Membership = { teamId: number; role: string }
export type Account = {
  id: number; name: string; roles: string[]; memberships: Membership[]
}
export type Named = { id: number; name: string }
export type Page<T> = { items: T[]; nextCursor: string | null; total: number }
export const roleNames: Record<string, string> = {
  system_admin: '系統管理者', security_admin: '資安管理者', team_owner: '團隊負責人',
  developer: '開發人員', viewer: '檢視者',
}

export const useSession = defineStore('session', () => {
  const user = shallowRef<Account & { csrf: string }>()
  const admin = computed(() => user.value?.roles.includes('system_admin'))
  const owners = computed(() => user.value?.memberships.filter(m => m.role === 'team_owner').map(m => m.teamId) ?? [])

  async function api<T>(path: string, method = 'GET', data?: unknown, token = user.value?.csrf): Promise<T> {
    const res = await fetch('/api/v1/' + path, {
      method,
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': token ?? '' },
      body: data == null ? undefined : JSON.stringify(data),
      signal: AbortSignal.timeout(15000),
    })
    if (res.status === 401) user.value = undefined
    if (!res.headers.get('content-type')?.includes('application/json')) throw Error('暫時無法連線。')
    const result = await res.json()
    if (!res.ok) throw Error(result.message)
    return result
  }

  async function list<T>(path: string): Promise<T[]> {
    const items: T[] = []
    let cursor: string | null = null
    do {
      const page: Page<T> = await api(path + '?limit=100' + (cursor ? '&cursor=' + cursor : ''))
      items.push(...page.items)
      cursor = page.nextCursor
    } while (cursor)
    return items
  }

  async function refresh() {
    user.value = await api('me')
  }
  async function logout() {
    await api('sessions/current', 'DELETE')
    user.value = undefined
  }
  return { user, admin, owners, refresh, logout, api, list }
})
