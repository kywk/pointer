<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { rematchFailed } from './assessment'
import { t } from './i18n'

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
    if ((await session.finished(jobId)).state === 'failed') throw Error(rematchFailed())
    rationale.value = ''
    emit('saved')
  })
}
</script>

<template>
  <form :aria-label="t('alerts.bulkReview')" class="batch" @submit.prevent="save">
    <p v-if="error" role="alert">{{ error }}</p>
    <p>{{ t('alerts.reviewTheSelectedAssessmentWith', { count: ids.length }) }}</p>
    <label>{{ t('alerts.conclusion') }}<select v-model="conclusion" required><option value="" disabled>{{ t('common.select') }}</option>
      <option value="confirmed">{{ t('alerts.confirmedMatch') }}</option><option value="not_affected">{{ t('alerts.notAffected') }}</option></select></label>
    <label>{{ t('alerts.rationale') }}<textarea v-model.trim="rationale" required maxlength="2000" rows="2"></textarea></label>
    <div><button class="primary" :disabled="busy">{{ busy ? t('alerts.processing') : t('alerts.submitBulkReview') }}</button></div>
  </form>
</template>

<style scoped>
.batch { margin-block: 1rem; padding: 1rem; background: light-dark(#f6f9fc, var(--ds-dark-lane)); border-radius: .4rem; }
</style>
