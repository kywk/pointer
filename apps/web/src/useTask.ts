import { t } from './i18n'
import { shallowRef } from 'vue'

// Only messages written for people are shown. What the browser reports about a
// request, in its own language, becomes one of ours.
export function messageOf(e: unknown) {
  if (e instanceof DOMException && e.name === 'TimeoutError') return t('ui.theResponseTimedOutTry')
  if (!(e instanceof Error) || e instanceof TypeError || e instanceof SyntaxError || e instanceof DOMException) {
    return t('ui.pointerCannotBeReachedTry')
  }
  return e.message
}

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
      error.value = messageOf(e)
    } finally {
      busy.value = false
    }
  }
  return { busy, error, run }
}
