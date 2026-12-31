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
  <header class="ds-head"><h1 class="ds-title">通知中心</h1></header>
  <p v-if="failure" role="alert">{{ failure }}</p>
  <PopupPermission />
  <section class="ds-panel">
    <div class="ds-panel-head">
      <label><input v-model="unread" type="checkbox" /> 只看未讀</label>
      <button v-if="inbox.unread && items.length" type="button" class="quiet" :disabled="marking" @click="readAll">全部標為已讀</button>
    </div>
    <p class="muted">已讀只影響你的清單。告警仍需有人接手。</p>
    <ListStatus v-bind="status" unit="則通知" />
    <p v-if="page && !page.total" class="ds-empty">{{ unread ? '沒有未讀通知。' : '還沒有通知。' }}</p>
    <article v-for="n in items" :key="n.id" class="record">
      <RouterLink :to="'/notifications/' + n.id" :class="{ unread: !n.readAt }">{{ titleOf(n) }}</RouterLink>
      <div class="row tags">
        <span class="ds-status" :data-tone="n.kind === 'alert' || n.kind === 'reminder' || n.kind === 'warning' || n.kind === 'channel' ? 'danger' : undefined">{{ noticeKinds[n.kind] }}</span>
        <span v-if="!n.readAt" class="ds-status">未讀</span>
        <span v-if="n.hours">{{ n.hours }} 小時未接手</span>
        <span v-if="n.alerts">{{ n.alerts }} 筆告警</span><span>{{ time(n.createdAt) }}</span>
      </div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>

<style scoped>
.unread { font-weight: 700; }
</style>
