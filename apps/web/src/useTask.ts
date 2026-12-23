import { shallowRef } from 'vue'

export function useTask() {
  const busy = shallowRef(false)
  const error = shallowRef('')
  async function run(action: () => Promise<void>) {
    if (busy.value) return
    busy.value = true
    error.value = ''
    try {
      await action()
    } catch (e) {
      error.value = e instanceof Error && !(e instanceof TypeError) ? e.message : '無法連線，請稍後再試。'
    } finally {
      busy.value = false
    }
  }
  return { busy, error, run }
}
