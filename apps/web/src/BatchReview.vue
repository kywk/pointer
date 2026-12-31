<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { rematchFailed } from './assessment'

const { ids } = defineProps<{ ids: number[] }>()
const emit = defineEmits<{ saved: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const conclusion = shallowRef('')
const rationale = shallowRef('')
// A repeated click keeps the key. Another answer is another request.
let key = crypto.randomUUID()
watch([() => ids, conclusion, rationale], () => { key = crypto.randomUUID() })
function save() {
  run(async () => {
    const { jobId } = await session.start('assessments/reviews', key, { assessmentIds: ids, conclusion: conclusion.value, rationale: rationale.value })
    if ((await session.finished(jobId)).state === 'failed') throw Error(rematchFailed)
    rationale.value = ''
    emit('saved')
  })
}
</script>

<template>
  <form aria-label="批次覆核" class="batch" @submit.prevent="save">
    <p v-if="error" role="alert">{{ error }}</p>
    <p>以同一結論覆核所選的 {{ ids.length }} 筆判定。各服務使用相同元件版本的建置一併套用。</p>
    <label>結論<select v-model="conclusion" required><option value="" disabled>請選擇</option>
      <option value="confirmed">確認命中</option><option value="not_affected">確認不受影響</option></select></label>
    <label>依據<textarea v-model.trim="rationale" required maxlength="2000" rows="2"></textarea></label>
    <div><button class="primary" :disabled="busy">{{ busy ? '處理中' : '送出批次覆核' }}</button></div>
  </form>
</template>

<style scoped>
.batch { margin-block: 1rem; padding: 1rem; background: light-dark(#f6f9fc, var(--ds-dark-lane)); border-radius: .4rem; }
</style>
