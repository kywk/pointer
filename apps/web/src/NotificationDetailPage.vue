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
import { t } from './i18n'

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
        <span v-if="item.hours">{{ t('notifications.unacknowledgedForHour', { hours: item.hours }) }}</span><span>{{ time(item.createdAt) }}</span>
        <span v-if="item.since">{{ t('notifications.to', { since: time(item.since), until: time(item.until) }) }}</span>
        <button v-if="item.recipient && item.readAt" type="button" class="quiet" :disabled="busy" @click="run(() => mark(false))">{{ t('notifications.markAsUnread') }}</button>
      </div>
    </header>
    <section v-if="item.vulnerability" class="ds-panel">
      <div class="ds-panel-head"><h2>{{ t('notifications.affectedServices') }}</h2>
        <RouterLink :to="'/vulnerabilities/' + item.vulnerability.key">{{ t('notifications.vulnerabilityDetails') }}</RouterLink></div>
      <p v-if="!item.alerts.length">{{ t('notifications.youDoNotHaveAccess') }}</p>
      <p v-else class="muted">{{ t('notifications.readingThisDoesNotAcknowledge') }}</p>
      <AlertLines :items="item.alerts" />
    </section>
    <template v-if="item.news">
      <p v-if="item.kind === 'warning'" class="muted">{{ t('notifications.theseArticlesMentionAttacksIn') }}</p>
      <p v-else-if="item.watchlist" class="muted">{{ t('notifications.aMatchOnlyMeansThat') }}<RouterLink :to="'/watchlists/' + item.watchlist.id">{{ t('notifications.openWatchlist') }}</RouterLink></p>
      <p v-if="item.items! > item.news.vulnerabilities.length + item.news.articles.length" class="muted">{{ t('notifications.inTotalOnlyTheMost', { items: item.items }) }}</p>
      <section v-if="item.news.vulnerabilities.length" class="ds-panel"><h2>{{ t('notifications.vulnerabilities') }}</h2><VulnerabilityLines :items="item.news.vulnerabilities" /></section>
      <section v-if="item.news.articles.length" class="ds-panel"><h2>{{ t('notifications.articles') }}</h2><ArticleLines :items="item.news.articles" /></section>
    </template>
    <DigestView v-if="item.digest" :digest="item.digest" :weekly="item.kind === 'weekly'" />
    <section v-if="item.kind === 'source'" class="ds-panel"><p>{{ t('notifications.thisSourceHasNotFinished') }}</p><RouterLink to="/sources">{{ t('notifications.viewSourceStatus') }}</RouterLink></section>
    <section v-if="item.kind === 'matching'" class="ds-panel"><p>{{ t('notifications.matchingOfAdvisoriesOrSBOMs') }}</p></section>
    <section v-if="item.kind === 'backup'" class="ds-panel"><p>{{ t('notifications.noDatabaseBackupHasSucceeded') }}</p><RouterLink to="/recovery">{{ t('notifications.viewBackupStatus') }}</RouterLink></section>
    <section v-if="item.kind === 'recovery'" class="ds-panel"><p>{{ t('notifications.theOriginalSystemMayHave') }}</p><RouterLink to="/recovery">{{ t('notifications.reviewHeldNotifications') }}</RouterLink></section>
    <section v-if="item.kind === 'channel'" class="ds-panel"><p>{{ t('notifications.automaticRetriesHaveEndedOr') }}</p><RouterLink to="/deliveries?state=problem">{{ t('notifications.viewDeliveryLog') }}</RouterLink></section>
  </article>
</template>
