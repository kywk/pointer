import { defineStore } from 'pinia'
import { computed, shallowRef } from 'vue'
import type { Admin } from './navigation'
import { locale } from './i18n'

export type Membership = { teamId: number; role: string }
export type Account = {
  id: number; name: string; roles: string[]; memberships: Membership[]
}
export type Job = { id: number; state: 'queued' | 'running' | 'succeeded' | 'partial' | 'failed'; errorCode: string | null; result: unknown }
export type Named = { id: number; name: string }
export type Page<T> = { items: T[]; nextCursor: string | null; total: number }
export const roleNames: Record<string, string> = {
  system_admin: '系統管理者', security_admin: '資安管理者', team_owner: '團隊負責人',
  developer: '開發人員', viewer: '檢視者',
}

export class Refusal extends Error {
  constructor(message: string, readonly code: string) { super(message) }
}

// An authenticator accepts 20 random bytes as 32 letters without padding.
export function newTotpKey() {
  const bits = Array.from(crypto.getRandomValues(new Uint8Array(20)), byte => byte.toString(2).padStart(8, '0')).join('')
  return bits.replace(/.{5}/g, chunk => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(chunk, 2)]!)
}

export const useSession = defineStore('session', () => {
  const user = shallowRef<Account & { csrf: string; oidc: boolean; totpEnrolled: boolean }>()
  // Why the person has to sign in again, shown above the form.
  const notice = shallowRef('')
  const admin = computed(() => user.value?.roles.includes('system_admin'))
  const security = computed(() => user.value?.roles.includes('security_admin'))
  const admits = (page?: Admin) => !page || admin.value || page === 'any' && security.value
  const owners = computed(() => user.value?.memberships.filter(m => m.role === 'team_owner').map(m => m.teamId) ?? [])

  async function request<T>(path: string, method: string, data?: unknown,
    { token = user.value?.csrf, key, signal }: { token?: string; key?: string; signal?: AbortSignal } = {}): Promise<T> {
    const form = data instanceof FormData
    // A bundle of public intelligence can take long on a slow network.
    const file = data instanceof Blob
    const timeout = AbortSignal.timeout(file ? 30 * 60000 : form ? 60000 : 15000)
    const res = await fetch('/api/v1/' + path, {
      method,
      headers: {
        'X-CSRF-Token': token ?? '',
        'Accept-Language': locale.value,
        ...(form ? {} : { 'Content-Type': file ? 'application/zip' : 'application/json' }),
        ...(key ? { 'Idempotency-Key': key } : {}),
      },
      body: form || file ? data : data == null ? undefined : JSON.stringify(data),
      signal: signal && typeof AbortSignal.any === 'function' ? AbortSignal.any([timeout, signal]) : timeout,
    })
    if (res.status === 401) user.value = undefined
    if (!res.headers.get('content-type')?.includes('application/json')) throw Error('暫時無法連線。')
    const result = await res.json()
    if (!res.ok) throw new Refusal(result.message, result.code)
    return result
  }

  function api<T>(path: string, method = 'GET', data?: unknown, token?: string, key?: string) {
    return request<T>(path, method, data, { token, key })
  }
  function getPage<T>(path: string, signal: AbortSignal) {
    return request<Page<T>>(path, 'GET', undefined, { signal })
  }

  function filenameFromDisposition(header: string | null, fallback: string) {
    if (!header) return fallback
    const utf8 = /filename\*\s*=\s*(?:UTF-8|utf-8)''([^;\r\n]+)/i.exec(header)
    let raw = ''
    if (utf8?.[1]) {
      try {
        raw = decodeURIComponent(utf8[1].trim().replace(/^["']|["']$/g, ''))
      } catch {
        raw = utf8[1].trim()
      }
    } else {
      const quoted = /filename\s*=\s*"([^"\r\n]+)"/i.exec(header)
      const plain = quoted ?? /filename\s*=\s*([^;\r\n]+)/i.exec(header)
      raw = plain?.[1]?.trim().replace(/^["']|["']$/g, '') ?? ''
    }
    const clean = raw.split(/[/\\]/).pop()?.trim() ?? ''
    return clean || fallback
  }

  async function download(path: string, fallbackFilename: string): Promise<string> {
    const res = await fetch('/api/v1/' + path, {
      method: 'GET',
      credentials: 'same-origin',
      headers: {
        'X-CSRF-Token': user.value?.csrf ?? '',
        'Accept-Language': locale.value,
      },
      signal: AbortSignal.timeout(60000),
    })
    if (res.status === 401) user.value = undefined
    if (!res.ok) {
      if (res.headers.get('content-type')?.includes('application/json')) {
        const result = await res.json()
        throw new Refusal(result.message, result.code)
      }
      throw Error('暫時無法匯出報告。')
    }
    const filename = filenameFromDisposition(res.headers.get('content-disposition'), fallbackFilename)
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = filename
    link.style.display = 'none'
    document.body.appendChild(link)
    try {
      link.click()
    } finally {
      link.remove()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
    }
    return filename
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

  // The key lets the same request be repeated safely after a lost answer.
  async function start<T>(path: string, key: string, data?: unknown) {
    return api<T & { jobId: number }>(path, 'POST', data, undefined, key)
  }
  async function finished(id: number): Promise<Job> {
    const deadline = Date.now() + 10 * 60000
    for (let wait = 400; Date.now() < deadline; wait = Math.min(wait * 1.5, 5000)) {
      const job = await api<Job>('jobs/' + id)
      if (job.state !== 'queued' && job.state !== 'running') return job
      await new Promise(resolve => setTimeout(resolve, wait))
    }
    throw Error('工作仍在執行，請稍後重新載入。')
  }

  async function refresh() {
    user.value = await api('me')
    notice.value = ''
  }
  async function logout() {
    await api('sessions/current', 'DELETE')
    user.value = undefined
  }
  return { user, notice, admin, security, admits, owners, refresh, logout, api, getPage, download, list, start, finished }
})
