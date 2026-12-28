<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { confirmAction } from './confirm'
import ListStatus from './ListStatus.vue'
import { usePaged } from './usePaged'
import { time } from './labels'
import { channels, deliveryStates, noticeKinds, problemOf, type Delivery } from './notification'
import DeliveryAttempts from './DeliveryAttempts.vue'

const route = useRoute()
const router = useRouter()
const session = useSession()
const { run, busy: sending, error: failure } = useTask()
const { page, items, busy, load, more, status } = usePaged<Delivery>('deliveries')
const state = shallowRef('')
const channel = shallowRef('')
const opened = shallowRef<number>()
watch(() => route.query, query => {
  state.value = String(query.state ?? '')
  channel.value = String(query.channel ?? '')
  opened.value = undefined
  load({ state: state.value, channel: channel.value })
}, { immediate: true })
function search() {
  router.push({ query: Object.fromEntries(Object.entries({ state: state.value, channel: channel.value }).filter(([, value]) => value)) })
}
async function retry(d: Delivery) {
  if (d.state === 'unknown' && !(await confirmAction({ title: '重新派送通知', message: '對方可能已經收到這則通知。確定要再送一次？', confirmText: '重新派送' }))) return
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
  <h1>派送紀錄</h1>
  <p v-if="failure" role="alert">{{ failure }}</p>
  <section>
    <form class="row filters" @submit.prevent="search">
      <label>結果<select v-model="state"><option value="">全部</option><option value="problem">需要處理</option>
        <option v-for="(name, value) in deliveryStates" :key="value" :value="value">{{ name }}</option></select></label>
      <label>管道<select v-model="channel"><option value="">全部</option><option v-for="(name, value) in channels" :key="value" :value="value">{{ name }}</option></select></label>
      <button :disabled="busy">篩選</button>
    </form>
    <ListStatus v-bind="status" unit="筆派送" />
    <article v-for="d in items" :key="d.id" class="record">
      <div class="row spread">
        <strong>{{ channels[d.channel] }} · {{ d.target }}</strong>
        <div class="row">
          <button type="button" class="quiet" :aria-expanded="opened === d.id" @click="opened = opened === d.id ? undefined : d.id">嘗試紀錄</button>
          <button v-if="['failed', 'unknown', 'skipped'].includes(d.state)" type="button" :disabled="sending" @click="retry(d)">補送</button>
        </div>
      </div>
      <div class="row tags">
        <span class="tag" :class="{ alarm: d.state === 'failed' || d.state === 'unknown' }">{{ deliveryStates[d.state] }}</span>
        <span>{{ noticeKinds[d.kind] }}{{ d.vulnerability ? ' ' + d.vulnerability : '' }}</span>
        <span>已嘗試 {{ d.attempts }} 次</span><span v-if="d.error">{{ problemOf(d.error) }}</span>
        <span v-if="d.nextAt">下次 {{ time(d.nextAt) }}</span><span>{{ time(d.createdAt) }} 建立</span>
      </div>
      <DeliveryAttempts v-if="opened === d.id" :key="d.version" :id="d.id" />
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>
