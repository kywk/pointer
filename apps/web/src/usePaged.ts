import { computed, onScopeDispose, shallowRef } from 'vue'
import { useSession, type Page } from './session'
import { messageOf } from './useTask'

export type Filters = Record<string, string | number | undefined>

// One filtered list. Later pages keep the filters that produced the first one,
// and a newer search replaces an older one that is still loading.
export function usePaged<T>(path: string, limit = 20) {
  const session = useSession()
  const page = shallowRef<Page<T>>()
  const busy = shallowRef(false)
  const error = shallowRef('')
  const items = computed(() => page.value?.items ?? [])
  const defaults = { limit: String(limit) }
  let applied = new URLSearchParams(defaults).toString()
  let failedCursor: string | undefined
  let pending: AbortController | undefined
  let disposed = false
  onScopeDispose(() => {
    disposed = true
    pending?.abort()
  })

  async function fetchPage(cursor?: string) {
    if (disposed) return
    pending?.abort()
    pending = new AbortController()
    const { signal } = pending
    const params = new URLSearchParams(applied)
    if (cursor) params.set('cursor', cursor)
    busy.value = true
    error.value = ''
    try {
      const next = await session.getPage<T>(path + '?' + params, signal)
      if (!signal.aborted) page.value = cursor ? { ...next, items: [...items.value, ...next.items] } : next
    } catch (e) {
      if (!signal.aborted) {
        failedCursor = cursor
        error.value = messageOf(e)
      }
    } finally {
      if (!signal.aborted) {
        pending = undefined
        busy.value = false
      }
    }
  }
  function load(filters?: Filters) {
    if (filters) {
      const params = new URLSearchParams(defaults)
      for (const [name, value] of Object.entries(filters)) if (value) params.set(name, String(value))
      const query = params.toString()
      if (query !== applied) page.value = undefined
      applied = query
    }
    return fetchPage()
  }
  async function more() {
    if (!busy.value && page.value?.nextCursor) await fetchPage(page.value.nextCursor)
  }
  function retry() {
    if (error.value) return fetchPage(failedCursor)
  }
  const status = computed(() => ({ page: page.value, busy: busy.value, error: error.value, onRetry: retry }))
  return { page, items, busy, error, load, more, retry, status }
}
