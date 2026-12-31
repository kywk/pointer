<script setup lang="ts">
import { onMounted, onUnmounted, shallowRef, useTemplateRef } from 'vue'
import UiIcon from './UiIcon.vue'
import { t } from './i18n'

// Stays open while a file is prepared, so that progress and errors are seen.
const open = shallowRef(false)
const fromStart = shallowRef(false)
const host = useTemplateRef<HTMLElement>('host')
const trigger = useTemplateRef<HTMLButtonElement>('trigger')
const width = 240

function toggle() {
  open.value = !open.value
  // Where the title wraps, the button moves to the left edge.
  if (open.value && trigger.value) fromStart.value = trigger.value.getBoundingClientRect().right < width + 16
}
function dismiss() {
  if (!open.value) return
  open.value = false
  trigger.value?.focus({ preventScroll: true })
}
// A download clicks a link of its own. Only the reader closes the menu.
function outside(event: Event) {
  if (event.isTrusted && open.value && !host.value?.contains(event.target as Node)) open.value = false
}
// An option is disabled while it works and loses the focus, so the key is read from the page.
function escape(event: KeyboardEvent) {
  if (event.key === 'Escape') dismiss()
}
onMounted(() => {
  document.addEventListener('keydown', escape)
  document.addEventListener('click', outside, true)
  document.addEventListener('focusin', outside)
})
onUnmounted(() => {
  document.removeEventListener('keydown', escape)
  document.removeEventListener('click', outside, true)
  document.removeEventListener('focusin', outside)
})
</script>

<template>
  <div ref="host" class="export-menu">
    <button ref="trigger" type="button" :aria-expanded="open" @click="toggle"><UiIcon name="download" :size="16" />{{ t('ui.export') }}<UiIcon name="down" :size="16" /></button>
    <div v-show="open" class="panel" :class="{ start: fromStart }" :style="{ width: width + 'px' }"><slot /></div>
  </div>
</template>

<style scoped>
.export-menu { position: relative; }
.export-menu > button { display: inline-flex; align-items: center; gap: 6px; }
.panel {
  position: absolute;
  z-index: 2;
  top: calc(100% + 4px);
  right: 0;
  padding: 4px;
  border: 1px solid var(--rule);
  border-radius: 10px;
  background: var(--color-surface);
  box-shadow: 0 8px 24px light-dark(#0f1f3326, #0009);
}
.panel.start { right: auto; left: 0; }
.panel :deep(.export + .export) { margin-top: 4px; padding-top: 4px; border-top: 1px solid var(--rule); }
.panel :deep(.export button) { display: block; width: 100%; min-height: 34px; padding: 6px 10px; border: 0; border-radius: 6px; font-weight: 400; text-align: start; }
.panel :deep(.export [role=alert]) { margin: 4px; }
@media (pointer: coarse) {
  .panel :deep(.export button) { min-height: 44px; }
}
</style>
