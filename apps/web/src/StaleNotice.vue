<script setup lang="ts">
import { onMounted, onUnmounted, shallowRef } from 'vue'
import { useSession, type Named, type Page } from './session'

const session = useSession()
const stale = shallowRef<Page<Named>>()
async function check() {
  try {
    stale.value = await session.api('sources?overdue=true&limit=3')
  } catch { /* The page itself reports connection problems. */ }
}
onMounted(check)
const timer = setInterval(check, 60000)
onUnmounted(() => clearInterval(timer))
</script>

<template>
  <p v-if="stale?.total" role="status" class="warning">
    情資更新已逾期，沒有新增判定不代表安全。{{ stale.items.map(s => s.name).join('、') }}<template v-if="stale.total > stale.items.length">等 {{ stale.total }} 個來源</template>。
    <RouterLink to="/sources">查看來源狀態</RouterLink>
  </p>
</template>
