<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession, type Named } from './session'
import { useTask } from './useTask'
import { confirmAction } from './confirm'
import { usePaged } from './usePaged'
import { day } from './labels'
import type { Hold } from './recovery'
import { t } from './i18n'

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
  if (!(await confirmAction({ title: t('administration.releaseAuditHold'), message: t('administration.releaseTheHoldOnExpired', { serviceName: h.service.name }), confirmText: t('administration.releaseHold') }))) return
  run(async () => {
    await session.api('retention-holds/' + h.id, 'DELETE')
    await load()
  })
}
const ended = (h: Hold) => h.releasedAt !== null || h.expiresAt !== null && new Date(h.expiresAt) < new Date()
</script>

<template>
  <section class="ds-panel" aria-labelledby="holds">
    <h2 id="holds">{{ t('administration.auditHolds') }}</h2>
    <p class="muted">{{ t('administration.keepsTheSBOMsAndClosed') }}</p>
    <p v-if="error || failure" role="alert">{{ error || failure }}</p>
    <form @submit.prevent="add">
      <label>{{ t('common.service') }}<select v-model="service" required><option v-for="s in services" :key="s.id" :value="s.id">{{ s.name }}</option></select></label>
      <label>{{ t('administration.buildIdLeaveBlankTo') }}<input v-model="build" maxlength="200"></label>
      <label>{{ t('administration.reasonForHold') }}<input v-model="reason" required maxlength="1000"></label>
      <label>{{ t('administration.holdUntilLeaveBlankTo') }}<input v-model="until" type="date"></label>
      <div><button :disabled="busy">{{ t('administration.addHold') }}</button></div>
    </form>
    <p v-if="page && !items.length">{{ t('administration.noAuditHolds') }}</p>
    <article v-for="h in items" :key="h.id" class="record">
      <div class="row spread"><strong>{{ h.service.name }}{{ h.build ? ' ' + h.build.name : '' }}</strong>
        <button v-if="!ended(h)" type="button" class="quiet" :disabled="busy" @click="release(h)">{{ t('administration.releaseHold') }}</button></div>
      <p>{{ h.reason }}</p>
      <div class="row tags"><span class="ds-status">{{ h.releasedAt ? t('administration.released') : ended(h) ? t('administration.expired') : t('administration.onHold') }}</span><span>{{ t('administration.createdBy', { createdAt: day(h.createdAt), createdBy: h.createdBy }) }}</span>
        <span v-if="h.expiresAt">{{ t('administration.heldUntil', { expiresAt: day(h.expiresAt) }) }}</span><span v-if="h.releasedAt">{{ t('administration.releasedBy', { releasedAt: day(h.releasedAt), releasedBy: h.releasedBy }) }}</span></div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="loading" @click="more">{{ t('common.loadMore') }}</button>
  </section>
</template>
