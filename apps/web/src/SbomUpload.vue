<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { shallowRef, useTemplateRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { reasonOf } from './labels'

const { serviceId } = defineProps<{ serviceId: number }>()
const emit = defineEmits<{ imported: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const form = useTemplateRef('form')
const notice = shallowRef('')
const progress = shallowRef('')
const historical = shallowRef(false)
// The same key is reused until an answer arrives, so a retry cannot import twice.
let key = crypto.randomUUID()

function send() {
  run(async () => {
    notice.value = ''
    progress.value = '上傳並檢查中…'
    const data = new FormData(form.value!)
    data.set('historical', String(historical.value))
    for (const name of ['imageDigest', 'retirementEvidence']) if (!data.get(name)) data.delete(name)
    try {
      const { jobId } = await session.start('services/' + serviceId + '/sboms', key, data)
      key = crypto.randomUUID()
      const job = await session.finished(jobId)
      progress.value = ''
      notice.value = job.state === 'succeeded' ? '匯入完成。' : ''
      if (job.state !== 'succeeded') throw Error('匯入失敗，' + reasonOf(job.errorCode) + '。原有清冊不受影響。')
      form.value?.reset()
      historical.value = false
    } catch (e) {
      progress.value = ''
      notice.value = ''
      throw e
    } finally {
      emit('imported')
    }
  })
}
function changed() {
  key = crypto.randomUUID()
  notice.value = ''
}
</script>

<template>
  <section>
    <h2 id="upload">匯入 CycloneDX 清冊</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-if="progress" role="status">{{ progress }}</p>
    <SuccessNotice v-model="notice" />
    <form ref="form" aria-labelledby="upload" @submit.prevent="send" @input="changed">
      <label>清冊檔案（JSON 1.6 或 1.7）<input name="file" type="file" accept=".json,application/json" required /></label>
      <label>建置識別碼<input name="buildId" maxlength="160" autocorrect="off" spellcheck="false" required /></label>
      <label>版本<input name="version" maxlength="160" autocorrect="off" spellcheck="false" required /></label>
      <label>映像摘要（選填）<input name="imageDigest" pattern="sha256:[0-9a-f]{64}" placeholder="sha256:" autocorrect="off" spellcheck="false" /></label>
      <label><input v-model="historical" type="checkbox" aria-describedby="historical-help" /> 這是補登的歷史版本</label>
      <small id="historical-help">歷史標記不代表已停止運行。附上停止運行證據，才不會發出預警。</small>
      <label v-if="historical">停止運行證據（選填，也可稍後在清冊頁登錄）<textarea name="retirementEvidence" rows="2" maxlength="300"></textarea></label>
      <div><button :disabled="busy">匯入清冊</button></div>
    </form>
  </section>
</template>
