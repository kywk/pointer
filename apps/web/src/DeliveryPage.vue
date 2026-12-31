<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { confirmAction } from './confirm'
import ListStatus from './ListStatus.vue'
import { useFilters } from './useFilters'
import { usePaged } from './usePaged'
import { time } from './labels'
import { channels, deliveryStates, noticeKinds, problemOf, type Delivery } from './notification'
import DeliveryAttempts from './DeliveryAttempts.vue'
import { t } from './i18n'

const route = useRoute()
const session = useSession()
const { run, busy: sending, error: failure } = useTask()
const { page, items, busy, load, more, status } = usePaged<Delivery>('deliveries')
const { form, apply: search } = useFilters(['state', 'channel'])
const opened = shallowRef<number>()
watch(() => route.query, () => {
  opened.value = undefined
  load({ ...form })
}, { immediate: true })
async function retry(d: Delivery) {
  if (d.state === 'unknown' && !(await confirmAction({ title: t('notifications.resendNotification'), message: t('notifications.theRecipientMayAlreadyHave'), confirmText: t('notifications.resend2') }))) return
  run(async () => {
    try {
      await session.api('deliveries/' + d.id + '/retry', 'POST', { version: d.version })
    } finally {
      await load()
    }
  })
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('notifications.deliveryLog') }}</h1></header>
  <p v-if="failure" role="alert">{{ failure }}</p>
  <section class="ds-panel">
    <form class="ds-toolbar filters" @submit.prevent="search">
      <label>{{ t('notifications.result') }}<select v-model="form.state"><option value="">{{ t('common.all') }}</option><option value="problem">{{ t('notifications.needsAttention') }}</option>
        <option v-for="(name, value) in deliveryStates" :key="value" :value="value">{{ name }}</option></select></label>
      <label>{{ t('notifications.channel') }}<select v-model="form.channel"><option value="">{{ t('common.all') }}</option><option v-for="(name, value) in channels" :key="value" :value="value">{{ name }}</option></select></label>
      <button :disabled="busy">{{ t('common.filter') }}</button>
    </form>
    <ListStatus v-bind="status" unit="deliveries" />
    <article v-for="d in items" :key="d.id" class="record">
      <div class="row spread">
        <strong>{{ channels[d.channel] }} · {{ d.target }}</strong>
        <div class="row">
          <button type="button" class="quiet" :aria-expanded="opened === d.id" @click="opened = opened === d.id ? undefined : d.id">{{ t('notifications.attempts') }}</button>
          <button v-if="['failed', 'unknown', 'skipped'].includes(d.state)" type="button" :disabled="sending" @click="retry(d)">{{ t('notifications.resend') }}</button>
        </div>
      </div>
      <div class="row tags">
        <span class="ds-status" :data-tone="d.state === 'failed' || d.state === 'unknown' ? 'danger' : undefined">{{ deliveryStates[d.state] }}</span>
        <span>{{ noticeKinds[d.kind] }}{{ d.vulnerability ? ' ' + d.vulnerability : '' }}</span>
        <span>{{ t('notifications.attempt', { attempts: d.attempts }) }}</span><span v-if="d.error">{{ problemOf(d.error) }}</span>
        <span v-if="d.nextAt">{{ t('notifications.next', { nextAt: time(d.nextAt) }) }}</span><span>{{ t('notifications.created', { createdAt: time(d.createdAt) }) }}</span>
      </div>
      <DeliveryAttempts v-if="opened === d.id" :key="d.version" :id="d.id" />
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
  </section>
</template>
