import { onMounted, watch, type ShallowRef, type WatchSource } from 'vue'
import { locale } from './i18n'

// A row of tabs scrolls sideways when it is too narrow, as English often is.
// This keeps the open tab readable without moving the page or the focus.
export function useTabInView(list: Readonly<ShallowRef<HTMLElement | null>>, open: WatchSource) {
  function reveal() {
    const row = list.value?.getBoundingClientRect()
    const tab = list.value?.querySelector('[aria-current], [aria-selected=true]')?.getBoundingClientRect()
    if (!row || !tab || tab.left >= row.left && tab.right <= row.right) return
    list.value!.scrollLeft += tab.left - row.left - (row.width - tab.width) / 2
  }
  onMounted(reveal)
  watch([open, locale, list], reveal, { flush: 'post' })
}
