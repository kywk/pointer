<script setup lang="ts">
import { onMounted, onUnmounted, shallowRef } from 'vue'
import { useRoute } from 'vue-router'
import { useSession, type Named, type Page } from './session'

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
    情資更新已逾期，沒有新增判定不代表安全。{{ stale.items.map(s => s.name).join('、') }}<template v-if="stale.total > stale.items.length">等 {{ stale.total }} 個來源</template>。
    <RouterLink to="/sources">查看來源狀態</RouterLink>
  </p>
</template>
