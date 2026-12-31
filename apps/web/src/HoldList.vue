<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession, type Named } from './session'
import { useTask } from './useTask'
import { confirmAction } from './confirm'
import { usePaged } from './usePaged'
import { day } from './labels'
import type { Hold } from './recovery'

const session = useSession()
const { run, busy, error } = useTask()
const { page, items, busy: loading, error: failure, load, more } = usePaged<Hold>('retention-holds')
const services = shallowRef<Named[]>([])
const service = shallowRef<number>()
const build = shallowRef('')
const reason = shallowRef('')
const until = shallowRef('')
onMounted(() => run(async () => {
  services.value = await session.list<Named>('services')
  await load()
}))
function add() {
  run(async () => {
    await session.api('retention-holds', 'POST', { serviceId: service.value, build: build.value, reason: reason.value, expiresAt: until.value ? new Date(until.value + 'T23:59:59').toISOString() : null })
    build.value = reason.value = until.value = ''
    await load()
  })
}
async function release(h: Hold) {
  if (!(await confirmAction({ title: '解除稽核保留', message: '解除「' + h.service.name + '」的保留？逾期資料會在下次清理時清除。', confirmText: '解除保留' }))) return
  run(async () => {
    await session.api('retention-holds/' + h.id, 'DELETE')
    await load()
  })
}
const ended = (h: Hold) => h.releasedAt !== null || h.expiresAt !== null && new Date(h.expiresAt) < new Date()
</script>

<template>
  <section class="ds-panel" aria-labelledby="holds">
    <h2 id="holds">稽核保留</h2>
    <p class="muted">調查或稽核期間，保留指定服務的清冊與已結案告警，不受期限影響。</p>
    <p v-if="error || failure" role="alert">{{ error || failure }}</p>
    <form @submit.prevent="add">
      <label>服務<select v-model="service" required><option v-for="s in services" :key="s.id" :value="s.id">{{ s.name }}</option></select></label>
      <label>建置識別碼（留空則保留整個服務）<input v-model="build" maxlength="200"></label>
      <label>保留理由<input v-model="reason" required maxlength="1000"></label>
      <label>保留至（留空則直到解除）<input v-model="until" type="date"></label>
      <div><button :disabled="busy">新增保留</button></div>
    </form>
    <p v-if="page && !items.length">尚無稽核保留。</p>
    <article v-for="h in items" :key="h.id" class="record">
      <div class="row spread"><strong>{{ h.service.name }}{{ h.build ? ' ' + h.build.name : '' }}</strong>
        <button v-if="!ended(h)" type="button" class="quiet" :disabled="busy" @click="release(h)">解除保留</button></div>
      <p>{{ h.reason }}</p>
      <div class="row tags"><span class="ds-status">{{ h.releasedAt ? '已解除' : ended(h) ? '已到期' : '保留中' }}</span><span>{{ day(h.createdAt) }} 由 {{ h.createdBy }} 建立</span>
        <span v-if="h.expiresAt">保留至 {{ day(h.expiresAt) }}</span><span v-if="h.releasedAt">{{ day(h.releasedAt) }} 由 {{ h.releasedBy }} 解除</span></div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="loading" @click="more">載入更多</button>
  </section>
</template>
