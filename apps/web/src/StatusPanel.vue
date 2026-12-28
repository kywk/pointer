<script setup lang="ts">
import { onMounted, onUnmounted, shallowRef } from 'vue'

const version = shallowRef('')
const pending = shallowRef(true)
const abort = new AbortController()
onUnmounted(() => abort.abort())
async function check() {
  pending.value = true
  version.value = ''
  try {
    const timeout = AbortSignal.timeout(6000)
    const response = await fetch('/api/v1/status', {
      signal: typeof AbortSignal.any === 'function' ? AbortSignal.any([abort.signal, timeout]) : timeout,
    })
    if (!response.ok) return
    const data = await response.json()
    if (data.status === 'ready' && data.version === (import.meta.env.VITE_VERSION || 'dev')) {
      version.value = data.version
    }
  } catch {
    // Network and invalid response errors share the same retry action.
  } finally {
    pending.value = false
  }
}
onMounted(check)
</script>

<template>
  <div role="status" class="connection">
    <span v-if="pending">正在檢查連線…</span>
    <template v-else-if="version"><span class="ready">API 已就緒</span> · {{ version }}</template>
    <template v-else>
      <span>暫時無法連線</span>，請稍後再試或確認前後端版次相同。
      <button @click="check">重新檢查</button>
    </template>
  </div>
</template>

<style scoped>
.connection { font-size: .9rem; color: #546278; }
.ready { color: #02775e; }
.ready::before { content: '●'; margin-right: .5em; }
</style>
