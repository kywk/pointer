import { computed, reactive, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'

// The address holds the filters of a list, so that a view can be shared,
// revisited and left with the back button. A default is not written there.
export function useFilters<K extends string>(names: readonly K[], defaults: Partial<Record<K, string>> = {}) {
  const route = useRoute()
  const router = useRouter()
  const read = (name: string) => String(route.query[name] ?? '')
  const form = reactive({}) as Record<K, string>
  watch(() => route.query, () => {
    for (const name of names) form[name] = read(name) || (defaults[name] ?? '')
  }, { immediate: true })
  // Conditions without a field, such as one service, stay in the address.
  function apply() {
    const query = { ...route.query }
    for (const name of names) {
      const value = form[name]
      if (value && value !== defaults[name]) query[name] = value
      else delete query[name]
    }
    return router.push({ query })
  }
  const filtered = computed(() => names.some(name => read(name)))
  return { form, read, apply, filtered }
}
