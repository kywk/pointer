import { nextTick, onUnmounted, shallowRef, watch, type ShallowRef } from 'vue'
import { START_LOCATION, useRouter } from 'vue-router'

// The heading of a page names it, also when the name of a record arrives later.
// After a move to another page, focus goes to the content and the name is read
// out. A change of filters keeps the focus where it is.
export function usePageFocus(main: Readonly<ShallowRef<HTMLElement | null>>) {
  const router = useRouter()
  const announced = shallowRef('')
  const heading = shallowRef('')
  let moved = false
  function retitle() {
    const text = main.value?.querySelector('h1')?.textContent?.trim() ?? ''
    heading.value = text
    document.title = text ? text + ' · Pointer' : 'Pointer'
    if (moved) announced.value = text
  }
  const observer = new MutationObserver(retitle)
  const stopRouter = router.afterEach((to, from, failure) => {
    if (failure || from === START_LOCATION || to.path === from.path) return
    moved = true
    announced.value = ''
    nextTick(() => {
      main.value?.focus({ preventScroll: true })
      retitle()
    })
  })
  const stopMain = watch(main, (el) => {
    observer.disconnect()
    if (!el) {
      heading.value = ''
      return
    }
    observer.observe(el, { subtree: true, childList: true, characterData: true })
    retitle()
  }, { immediate: true, flush: 'post' })
  onUnmounted(() => {
    stopMain()
    observer.disconnect()
    stopRouter()
  })
  return { announced, heading }
}
