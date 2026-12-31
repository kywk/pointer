<script setup lang="ts">
import { watch } from 'vue'

const message = defineModel<string>({ required: true })
watch(message, (text, _, cleanup) => {
  if (!text) return
  const timer = setTimeout(() => { message.value = '' }, 3000)
  cleanup(() => clearTimeout(timer))
}, { immediate: true })
</script>

<template>
  <div role="status"><p v-if="message">{{ message }}</p></div>
</template>

<style scoped>
p {
  position: fixed; z-index: 4; right: 16px; top: 76px; max-width: min(380px, 100% - 32px); margin: 0;
  padding: 12px 16px; border-radius: var(--radius-md); color: light-dark(#115640, var(--ds-success)); background: light-dark(#e8faf2, var(--ds-success-soft));
  border: 1px solid light-dark(#83c4ab, color-mix(in srgb, var(--ds-success) 45%, transparent)); box-shadow: 0 6px 24px light-dark(#16243820, #0009); pointer-events: none;
}
</style>
