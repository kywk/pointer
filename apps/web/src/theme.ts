import { onMounted, onUnmounted, shallowRef } from 'vue'

export const THEMES = ['system', 'light', 'dark'] as const
export type Theme = (typeof THEMES)[number]

// theme.js applies and keeps the choice before the first paint. This only mirrors it.
type Shared = { readonly choice: Theme; set(value: Theme): void }
const shared = () => typeof window === 'undefined' ? undefined : (window as { dogstackTheme?: Shared }).dogstackTheme

export function useTheme() {
  const theme = shallowRef<Theme>(shared()?.choice ?? 'system')
  const follow = () => { theme.value = shared()?.choice ?? 'system' }
  onMounted(() => { addEventListener('dogstack:theme', follow); follow() })
  onUnmounted(() => removeEventListener('dogstack:theme', follow))
  return { theme, setTheme: (value: Theme) => shared()?.set(value) }
}
