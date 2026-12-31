<script setup lang="ts">
import { onUnmounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { providerReason, type AiSettings } from './digest'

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
    <h2>測試供應端</h2>
    <p class="muted">以一篇虛構報導測試已儲存的設定，不計入篇數上限。</p>
    <p v-if="error" role="alert">{{ error }}</p>
    <div role="status">
      <template v-if="result">
        <p v-if="result.state === 'waiting'">等待供應端回覆{{ result.error ? '，上次嘗試：' + providerReason(result.error) : '' }}</p>
        <p v-else-if="result.state === 'failed'">測試失敗：{{ providerReason(result.error) }}（{{ time(result.createdAt) }}）</p>
        <template v-else><p>測試成功（{{ time(result.finishedAt) }}）。AI 回覆如下：</p><blockquote><strong>{{ result.title }}</strong><p>{{ result.summary }}</p></blockquote></template>
      </template>
    </div>
    <div><button type="button" :disabled="busy" @click="send">{{ busy ? '測試中' : '測試' }}</button></div>
  </section>
</template>

<style scoped>
blockquote { margin: .6rem 0 1rem; padding: 12px 16px; border-radius: var(--radius-sm); background: var(--color-background); overflow-wrap: anywhere; }
</style>
