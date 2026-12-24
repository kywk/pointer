import { nextTick, onMounted, onUnmounted, shallowRef, type ShallowRef } from 'vue'
import { START_LOCATION, useRouter } from 'vue-router'

// The heading of a page names it, also when the name of a record arrives later.
// After a move to another page, focus goes to the content and the name is read
// out. A change of filters keeps the focus where it is.
export function usePageFocus(main: Readonly<ShallowRef<HTMLElement | null>>) {
  const router = useRouter()
  const announced = shallowRef('')
  let moved = false
  function retitle() {
    const heading = main.value?.querySelector('h1')?.textContent?.trim() ?? ''
    document.title = heading ? heading + ' · Pointer' : 'Pointer'
    if (moved) announced.value = heading
  }
  const observer = new MutationObserver(retitle)
  const stop = router.afterEach((to, from, failure) => {
    if (failure || from === START_LOCATION || to.path === from.path) return
    moved = true
    announced.value = ''
    nextTick(() => {
      main.value?.focus({ preventScroll: true })
      retitle()
    })
  })
  onMounted(() => {
    observer.observe(main.value!, { subtree: true, childList: true, characterData: true })
    retitle()
  })
  onUnmounted(() => {
    observer.disconnect()
    stop()
  })
  return { announced }
}
