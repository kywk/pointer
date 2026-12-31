<script setup lang="ts">
import { onMounted, onUnmounted, shallowRef } from 'vue'
import { useRoute } from 'vue-router'
import { useSession, type Named, type Page } from './session'
import { t } from './i18n'

const route = useRoute()
const session = useSession()
const stale = shallowRef<Page<Named>>()
async function check() {
  if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return
  try {
    stale.value = await session.api('sources?overdue=true&limit=3')
  } catch { /* The page itself reports connection problems. */ }
}
onMounted(() => {
  check()
  document.addEventListener('visibilitychange', check)
})
const timer = setInterval(check, 60000)
onUnmounted(() => {
  clearInterval(timer)
  if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', check)
})
</script>

<template>
  <p v-if="stale?.total && route.path !== '/'" role="status" class="warning">
    {{ stale.total > stale.items.length ? t('intelligence.intelUpdatesAreOverdueSo', { list: stale.items.map(s => s.name).join(t('common.separator')), total: stale.total }) : t('intelligence.intelUpdatesAreOverdueSoNoNew', { list: stale.items.map(s => s.name).join(t('common.separator')) }) }}
    <RouterLink to="/sources">{{ t('intelligence.viewSourceStatus') }}</RouterLink>
  </p>
</template>
