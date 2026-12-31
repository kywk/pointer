<script setup lang="ts">
import { onUnmounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { providerReason, type AiSettings } from './digest'
import { t } from './i18n'

const { last } = defineProps<{ last: AiSettings['test'] }>()
const session = useSession()
const { run, busy, error } = useTask()
const result = shallowRef(last)
let open = true
onUnmounted(() => { open = false })
function send() {
  run(async () => {
    const { id } = await session.api<{ id: number }>('admin/ai/tests', 'POST')
    // Models may take minutes. Leaving the page does not stop the test.
    for (let i = 0; i < 150 && open; i++) {
      const { test } = await session.api<AiSettings>('admin/ai')
      if (test && test.id >= id) {
        result.value = test
        if (test.state !== 'waiting') return
      }
      await new Promise(resolve => setTimeout(resolve, 2000))
    }
  })
}
</script>

<template>
  <section class="ds-panel">
    <h2>{{ t('administration.testProvider') }}</h2>
    <p class="muted">{{ t('administration.testsTheSavedSettingsWith') }}</p>
    <p v-if="error" role="alert">{{ error }}</p>
    <div role="status">
      <template v-if="result">
        <p v-if="result.state === 'waiting'">{{ t('administration.waitingForTheProvider', { error: result.error ? t('administration.lastAttempt', { providerReason: providerReason(result.error) }) : '' }) }}</p>
        <p v-else-if="result.state === 'failed'">{{ t('administration.testFailed', { providerReason: providerReason(result.error), createdAt: time(result.createdAt) }) }}</p>
        <template v-else><p>{{ t('administration.testSucceededAiReplied', { finishedAt: time(result.finishedAt) }) }}</p><blockquote><strong>{{ result.title }}</strong><p>{{ result.summary }}</p></blockquote></template>
      </template>
    </div>
    <div><button type="button" :disabled="busy" @click="send">{{ busy ? t('administration.testing') : t('administration.runTest') }}</button></div>
  </section>
</template>

<style scoped>
blockquote { margin: .6rem 0 1rem; padding: 12px 16px; border-radius: var(--radius-sm); background: var(--color-background); overflow-wrap: anywhere; }
</style>
