import { computed, shallowRef } from 'vue'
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
  let applied: Filters = {}
  let latest = 0

  async function fetchPage(cursor?: string) {
    const turn = ++latest
    const params = new URLSearchParams({ limit: String(limit) })
    for (const [name, value] of Object.entries(applied)) if (value) params.set(name, String(value))
    if (cursor) params.set('cursor', cursor)
    busy.value = true
    error.value = ''
    try {
      const next = await session.api<Page<T>>(path + '?' + params)
      if (turn === latest) page.value = cursor ? { ...next, items: [...items.value, ...next.items] } : next
    } catch (e) {
      if (turn === latest) error.value = messageOf(e)
    } finally {
      if (turn === latest) busy.value = false
    }
  }
  function load(filters: Filters = applied) {
    applied = { ...filters }
    return fetchPage()
  }
  async function more() {
    if (page.value?.nextCursor) await fetchPage(page.value.nextCursor)
  }
  return { page, items, busy, error, load, more }
}
