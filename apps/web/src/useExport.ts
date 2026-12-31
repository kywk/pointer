import { shallowRef } from 'vue'
import { useSession } from './session'
import { messageOf } from './useTask'

// One download at a time. The notice names the file that was saved.
export function useExport<F extends string>(done: () => string) {
  const session = useSession()
  const active = shallowRef<F | null>(null)
  const error = shallowRef('')
  const notice = shallowRef('')
  async function save(format: F, path: string, fallback: string) {
    if (active.value !== null) return
    active.value = format
    error.value = notice.value = ''
    try {
      notice.value = done() + ' ' + await session.download(path, fallback)
    } catch (e) {
      error.value = messageOf(e)
    } finally {
      active.value = null
    }
  }
  return { active, error, notice, save }
}
