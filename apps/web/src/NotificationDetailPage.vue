<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { useInbox } from './inbox'
import { useTask } from './useTask'
import { time } from './labels'
import { noticeKinds, titleOf, type NoticeDetail } from './notification'
import AlertLines from './AlertLines.vue'
import DigestView from './DigestView.vue'

const route = useRoute()
const session = useSession()
const inbox = useInbox()
const { run, busy, error } = useTask()
const item = shallowRef<NoticeDetail>()
const mark = async (read: boolean) => {
  await session.api('notifications/' + item.value!.id + '/read', 'PUT', { read })
  item.value = { ...item.value!, readAt: read ? new Date().toISOString() : null }
  await inbox.refresh()
}
watch(() => route.params.id, () => {
  item.value = undefined
  run(async () => {
    item.value = await session.api('notifications/' + route.params.id)
    if (item.value!.recipient && !item.value!.readAt) await mark(true)
  })
}, { immediate: true })
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <article v-if="item" :key="item.id">
    <h1>{{ titleOf(item) }}</h1>
    <div class="row tags">
      <span class="tag" :class="{ alarm: item.kind === 'alert' || item.kind === 'reminder' }">{{ noticeKinds[item.kind] }}</span>
      <span v-if="item.hours">{{ item.hours }} 小時未接手</span><span>{{ time(item.createdAt) }}</span>
      <span v-if="item.since">{{ time(item.since) }} 至 {{ time(item.until) }}</span>
      <button v-if="item.recipient && item.readAt" type="button" class="quiet" :disabled="busy" @click="run(() => mark(false))">標為未讀</button>
    </div>
    <section v-if="item.vulnerability">
      <div class="row spread"><h2>受影響的服務</h2>
        <RouterLink :to="{ path: '/intelligence', query: { q: item.vulnerability.key } }">漏洞情報</RouterLink></div>
      <p v-if="!item.alerts.length">這則通知涉及的服務不在你的查閱範圍。</p>
      <p v-else class="muted">已讀不代表接手。請開啟各筆告警處理。</p>
      <AlertLines :items="item.alerts" />
    </section>
    <DigestView v-if="item.digest" :digest="item.digest" :weekly="item.kind === 'weekly'" />
    <section v-if="item.kind === 'source'"><p>這個來源超過更新間隔仍未完成更新，沒有新增判定不代表安全。</p><RouterLink to="/sources">查看來源狀態</RouterLink></section>
    <section v-if="item.kind === 'channel'"><p>自動重試已結束，或無法確認對方是否收到。請核對後決定是否補送。</p><RouterLink to="/deliveries?state=problem">查看派送紀錄</RouterLink></section>
  </article>
</template>
