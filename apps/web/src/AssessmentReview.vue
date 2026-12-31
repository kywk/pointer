<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { rematchFailed, verdicts, type AssessmentDetail } from './assessment'

const { assessment, allowed } = defineProps<{ assessment: AssessmentDetail; allowed: boolean }>()
const emit = defineEmits<{ saved: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const conclusion = shallowRef('')
const rationale = shallowRef('')
// A repeated click after a lost answer must not record a second review.
// Another answer is another request.
let key = crypto.randomUUID()
watch([conclusion, rationale], () => { key = crypto.randomUUID() })
function save() {
  run(async () => {
    const { jobId } = await session.start('assessments/' + assessment.id + '/reviews', key, { conclusion: conclusion.value, rationale: rationale.value })
    if ((await session.finished(jobId)).state === 'failed') throw Error(rematchFailed)
    emit('saved')
  })
}
</script>

<template>
  <section v-if="allowed || assessment.reviews.length" class="ds-panel">
    <h2>資安覆核</h2>
    <div v-for="r in assessment.reviews" :key="r.id" class="record">
      <strong>{{ verdicts[r.conclusion] }}</strong> <span v-if="!r.applies" class="ds-status">公告範圍已變更，不再適用</span>
      <p class="rationale">{{ r.rationale }}</p>
      <small>帳號 #{{ r.reviewedBy }} 於 {{ time(r.reviewedAt) }} 覆核</small>
    </div>
    <form v-if="allowed" @submit.prevent="save">
      <p v-if="error" role="alert">{{ error }}</p>
      <p class="muted">結論套用到此服務所有使用相同元件版本的建置。公告的適用範圍改變時，需重新覆核。</p>
      <label>結論<select v-model="conclusion" required><option value="" disabled>請選擇</option>
        <option value="confirmed">確認命中</option><option value="not_affected">確認不受影響</option></select></label>
      <label>依據<textarea v-model.trim="rationale" required maxlength="2000" rows="3" /></label>
      <button class="primary" :disabled="busy">{{ busy ? '處理中' : '送出覆核' }}</button>
    </form>
  </section>
</template>

<style scoped>
.rationale { white-space: pre-line; overflow-wrap: anywhere; }
</style>
