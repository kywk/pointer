<script setup lang="ts">
import { onMounted, onUnmounted } from 'vue'
import { useInbox } from './inbox'
import { t } from './i18n'

const inbox = useInbox()
// The page itself reports connection problems.
const check = () => {
  if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return
  inbox.refresh().catch(() => {})
}
onMounted(() => {
  check()
  document.addEventListener('visibilitychange', check)
})
const timer = setInterval(check, 20000)
onUnmounted(() => {
  clearInterval(timer)
  if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', check)
})
</script>

<template>
  <span v-if="inbox.unread" class="count"><span class="hidden">{{ t('notifications.unread') }}</span>{{ inbox.unread > 99 ? '99+' : inbox.unread }}</span>
</template>

<style scoped>
.count {
  margin-left: .25rem;
  padding: .1rem .45rem;
  border-radius: 1rem;
  background: light-dark(#b3311d, #ff9d7c);
  color: var(--ds-on-accent);
  font-size: 12px;
  font-weight: 700;
  line-height: 1.25;
  font-variant-numeric: tabular-nums;
}
.hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
</style>
