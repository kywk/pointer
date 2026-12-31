<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { useInbox } from './inbox'
import { useTask } from './useTask'
import { time } from './labels'
import { noticeKinds, titleOf, type NoticeDetail } from './notification'
import AlertLines from './AlertLines.vue'
import ArticleLines from './ArticleLines.vue'
import DigestView from './DigestView.vue'
import VulnerabilityLines from './VulnerabilityLines.vue'
import SkeletonBlock from './SkeletonBlock.vue'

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
  <section v-else-if="!item" class="ds-panel"><SkeletonBlock :rows="6" /></section>
  <article v-if="item" :key="item.id">
    <header class="ds-head"><h1 class="ds-title">{{ titleOf(item) }}</h1>
      <div class="row tags">
        <span class="ds-status" :data-tone="item.kind === 'alert' || item.kind === 'reminder' || item.kind === 'warning' ? 'danger' : undefined">{{ noticeKinds[item.kind] }}</span>
        <span v-if="item.hours">{{ item.hours }} 小時未接手</span><span>{{ time(item.createdAt) }}</span>
        <span v-if="item.since">{{ time(item.since) }} 至 {{ time(item.until) }}</span>
        <button v-if="item.recipient && item.readAt" type="button" class="quiet" :disabled="busy" @click="run(() => mark(false))">標為未讀</button>
      </div>
    </header>
    <section v-if="item.vulnerability" class="ds-panel">
      <div class="ds-panel-head"><h2>受影響的服務</h2>
        <RouterLink :to="'/vulnerabilities/' + item.vulnerability.key">漏洞情報</RouterLink></div>
      <p v-if="!item.alerts.length">這則通知涉及的服務不在你的查閱範圍。</p>
      <p v-else class="muted">已讀不代表接手。請開啟各筆告警處理。</p>
      <AlertLines :items="item.alerts" />
    </section>
    <template v-if="item.news">
      <p v-if="item.kind === 'warning'" class="muted">這些報導提到正在發生的攻擊，但還沒有審核過的來源佐證。請先查證，公司服務尚未因此列為受影響。</p>
      <p v-else-if="item.watchlist" class="muted">符合條件只代表主題相關，不代表公司服務受影響。<RouterLink :to="'/watchlists/' + item.watchlist.id">開啟關注清單</RouterLink></p>
      <p v-if="item.items! > item.news.vulnerabilities.length + item.news.articles.length" class="muted">共 {{ item.items }} 筆，只列出最重要的部分。</p>
      <section v-if="item.news.vulnerabilities.length" class="ds-panel"><h2>漏洞</h2><VulnerabilityLines :items="item.news.vulnerabilities" /></section>
      <section v-if="item.news.articles.length" class="ds-panel"><h2>報導</h2><ArticleLines :items="item.news.articles" /></section>
    </template>
    <DigestView v-if="item.digest" :digest="item.digest" :weekly="item.kind === 'weekly'" />
    <section v-if="item.kind === 'source'" class="ds-panel"><p>這個來源超過更新間隔仍未完成更新，沒有新增判定不代表安全。</p><RouterLink to="/sources">查看來源狀態</RouterLink></section>
    <section v-if="item.kind === 'matching'" class="ds-panel"><p>公告或清冊的比對連續失敗。系統會自動重試，間隔最長一小時。恢復前風險判定可能不完整，沒有告警不代表安全。請查看 worker 的日誌。</p></section>
    <section v-if="item.kind === 'backup'" class="ds-panel"><p>超過 26 小時沒有成功的資料庫備份。請查看 backup 服務的日誌與備份目錄的可用空間。</p><RouterLink to="/recovery">查看備份狀態</RouterLink></section>
    <section v-if="item.kind === 'recovery'" class="ds-panel"><p>備份之後，原系統可能已送出部分通知。請逐筆核對後決定補送或略過。</p><RouterLink to="/recovery">核對待確認的通知</RouterLink></section>
    <section v-if="item.kind === 'channel'" class="ds-panel"><p>自動重試已結束，或無法確認對方是否收到。請核對後決定是否補送。</p><RouterLink to="/deliveries?state=problem">查看派送紀錄</RouterLink></section>
  </article>
</template>
