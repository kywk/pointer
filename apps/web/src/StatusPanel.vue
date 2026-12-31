<script setup lang="ts">
import { onMounted, onUnmounted, shallowRef } from 'vue'
import { t } from './i18n'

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
    <span v-if="pending">{{ t('status.checking') }}</span>
    <template v-else-if="version"><span class="ready">{{ t('status.ready') }}</span> · {{ version }}</template>
    <template v-else>
      <span>{{ t('status.unavailable') }}</span>{{ t('status.retryHint') }}
      <button @click="check">{{ t('status.recheck') }}</button>
    </template>
  </div>
</template>

<style scoped>
.connection { font-size: 12px; color: light-dark(#546278, var(--ds-dark-muted)); }
.ready { color: light-dark(#02775e, var(--ds-success)); }
.ready::before { content: ''; display: inline-block; width: 8px; height: 8px; margin-right: 6px; border-radius: 50%; background: currentColor; }
</style>
