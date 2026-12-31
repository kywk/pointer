<script setup lang="ts">
import { onMounted, shallowRef, watch } from 'vue'
import { useSession } from './session'
import { useInbox } from './inbox'
import { useTask } from './useTask'
import { usePaged } from './usePaged'
import { time } from './labels'
import { noticeKinds, titleOf, type Received } from './notification'
import PopupPermission from './PopupPermission.vue'
import ListStatus from './ListStatus.vue'
import { t } from './i18n'

const session = useSession()
const inbox = useInbox()
const { run, busy: marking, error: failure } = useTask()
const { page, items, busy, load, more, status } = usePaged<Received>('notifications')
const unread = shallowRef(false)
const show = () => load({ unread: unread.value ? '1' : '' })
onMounted(show)
watch(unread, show)
function readAll() {
  run(async () => {
    await session.api('notifications/read', 'PUT', { upTo: items.value[0]!.id })
    await Promise.all([show(), inbox.refresh()])
  })
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('notifications.notifications') }}</h1></header>
  <p v-if="failure" role="alert">{{ failure }}</p>
  <PopupPermission />
  <section class="ds-panel">
    <div class="ds-panel-head">
      <label><input v-model="unread" type="checkbox" /> {{ t('notifications.onlyUnread') }}</label>
      <button v-if="inbox.unread && items.length" type="button" class="quiet" :disabled="marking" @click="readAll">{{ t('notifications.markAllAsRead') }}</button>
    </div>
    <p class="muted">{{ t('notifications.readStatusOnlyAffectsYour') }}</p>
    <ListStatus v-bind="status" unit="notifications" />
    <p v-if="page && !page.total" class="ds-empty">{{ unread ? t('notifications.noUnreadNotifications') : t('notifications.noNotificationsYet') }}</p>
    <article v-for="n in items" :key="n.id" class="record">
      <RouterLink :to="'/notifications/' + n.id" :class="{ unread: !n.readAt }">{{ titleOf(n) }}</RouterLink>
      <div class="row tags">
        <span class="ds-status" :data-tone="n.kind === 'alert' || n.kind === 'reminder' || n.kind === 'warning' || n.kind === 'channel' ? 'danger' : undefined">{{ noticeKinds[n.kind] }}</span>
        <span v-if="!n.readAt" class="ds-status">{{ t('notifications.unread2') }}</span>
        <span v-if="n.hours">{{ t('notifications.unacknowledgedForHour', { hours: n.hours }) }}</span>
        <span v-if="n.alerts">{{ t('notifications.alert', { alerts: n.alerts }) }}</span><span>{{ time(n.createdAt) }}</span>
      </div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
  </section>
</template>

<style scoped>
.unread { font-weight: 700; }
</style>
