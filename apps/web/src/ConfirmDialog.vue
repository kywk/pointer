<script setup lang="ts">
import { nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { activeConfirm, registerConfirmHost, settleConfirm } from './confirm'
import { t } from './i18n'

const dialogEl = ref<HTMLDialogElement | null>(null)
const cancelBtn = ref<HTMLButtonElement | null>(null)

onMounted(() => registerConfirmHost(true))
onUnmounted(() => registerConfirmHost(false))

watch(activeConfirm, async (pending) => {
  await nextTick()
  const el = dialogEl.value
  if (!el) return
  if (pending) {
    if (!el.open && typeof el.showModal === 'function') {
      el.showModal()
      cancelBtn.value?.focus()
    }
  } else if (el.open) {
    el.close()
  }
})

function onCancel(e: Event) {
  e.preventDefault()
  settleConfirm(false)
}

function onBackdropClick(e: MouseEvent) {
  if (e.target === dialogEl.value) settleConfirm(false)
}
</script>

<template>
  <dialog
    ref="dialogEl"
    class="confirm-dialog"
    aria-labelledby="confirm-dialog-title"
    aria-describedby="confirm-dialog-message"
    @cancel="onCancel"
    @click="onBackdropClick"
  >
    <div v-if="activeConfirm" class="confirm-body">
      <h2 id="confirm-dialog-title">{{ activeConfirm.title || t('confirm.defaultTitle') }}</h2>
      <p id="confirm-dialog-message">{{ activeConfirm.message }}</p>
      <div class="row confirm-actions">
        <button ref="cancelBtn" type="button" class="quiet" @click="settleConfirm(false)">
          {{ activeConfirm.cancelText || t('confirm.cancel') }}
        </button>
        <button type="button" class="primary" :class="{ danger: activeConfirm.danger !== false }" @click="settleConfirm(true)">
          {{ activeConfirm.confirmText || t('confirm.proceed') }}
        </button>
      </div>
    </div>
  </dialog>
</template>

<style scoped>
.confirm-dialog {
  width: min(440px, calc(100vw - 32px));
  padding: 24px;
  border: 1px solid var(--color-border);
  border-radius: var(--radius-md);
  background: var(--color-surface);
  color: var(--color-text-primary);
  box-shadow: 0 18px 40px light-dark(rgba(9, 22, 41, 0.22), #0009);
}
.confirm-body { display: grid; gap: 12px; }
.confirm-body h2 { margin: 0; font-size: 18px; }
.confirm-body p { margin: 0; color: var(--color-text-secondary); line-height: 1.55; }
.confirm-actions { justify-content: flex-end; margin-top: 8px; }
.primary.danger { background: light-dark(#8d2a1b, var(--ds-danger)); border-color: light-dark(#8d2a1b, var(--ds-danger)); color: var(--ds-on-accent); }
.primary.danger:hover { background: light-dark(#742114, #ffb79f); border-color: light-dark(#742114, #ffb79f); }
</style>
