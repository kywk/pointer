<script setup lang="ts">
import { onMounted, onUnmounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useInbox } from './inbox'
import { messageOf } from './useTask'
import { unassessed } from './exposure'
import type { Overview } from './reading'
import UiIcon from './UiIcon.vue'
import AlertLines from './AlertLines.vue'
import DailyBrief from './DailyBrief.vue'
import OverviewInventory from './OverviewInventory.vue'
import OverviewNews from './OverviewNews.vue'
import OverviewProgress from './OverviewProgress.vue'
import OverviewSources from './OverviewSources.vue'
import OverviewTeams from './OverviewTeams.vue'
import OverviewUpgrades from './OverviewUpgrades.vue'

const session = useSession()
const inbox = useInbox()
const home = shallowRef<Overview>()
const error = shallowRef('')
async function load() {
  try {
    home.value = await session.api('overview')
    error.value = ''
  } catch (e) { error.value = messageOf(e) }
}
onMounted(load)
// The page often stays open during the day.
const timer = setInterval(() => { if (document.visibilityState === 'visible') load() }, 60000)
onUnmounted(() => clearInterval(timer))
</script>

<template>
  <h1>總覽</h1>
  <p v-if="error" role="alert">{{ error }}</p>
  <p v-if="!home && !error" role="status">載入中</p>
  <template v-if="home">
    <p v-if="home.inventory.comparison === 'missing'" role="status" class="warning"><strong>公司風險尚未評估。</strong>你可查看的服務還沒有軟體清冊，沒有告警不代表安全。公開情報與關注清單仍可使用。
      <RouterLink v-if="home.inventory.services" to="/services">匯入清冊</RouterLink></p>
    <p v-else-if="home.inventory.comparison === 'failed'" role="status" class="warning"><strong>風險比對失敗。</strong>目前的判定可能不完整，沒有告警不代表安全。系統會自動重試。</p>
    <p v-else-if="home.inventory.comparison === 'pending'" role="status" class="warning"><strong>清冊比對中。</strong>部分服務的風險尚未評估完成，沒有告警不代表安全。</p>
    <dl class="figures">
      <div><dt><UiIcon name="alerts" />須立即處理</dt><dd :class="{ hot: home.alerts.immediate }">{{ home.alerts.immediate }}</dd></div>
      <div><dt><UiIcon name="intelligence" />其他高風險</dt><dd>{{ home.alerts.other }}</dd></div>
      <div><dt><UiIcon name="clock" />{{ home.role === 'security' ? '重大告警未接手' : '尚未接手' }}</dt><dd>{{ home.alerts.waiting }}</dd></div>
      <div><dt><UiIcon name="user" />由我負責</dt><dd><RouterLink to="/alerts?mine=1">{{ home.alerts.assigned }}</RouterLink></dd></div>
      <div><dt><UiIcon name="notifications" />未讀通知</dt><dd><RouterLink to="/notifications">{{ inbox.unread }}</RouterLink></dd></div>
    </dl>
    <div class="dashboard">
      <section>
        <div class="row spread"><h2>{{ home.role === 'security' ? '全公司重大與已遭利用告警' : '待處理告警' }}</h2>
          <RouterLink :to="home.role === 'security' ? '/alerts?urgency=immediate' : '/alerts'">查看全部</RouterLink></div>
        <p v-if="!home.alerts.items.length">{{ home.inventory.comparison === 'done' ? '目前沒有待處理的告警。' : unassessed[home.inventory.comparison] + '。' }}</p>
        <AlertLines :items="home.alerts.items" />
      </section>
      <DailyBrief />
      <template v-if="home.role === 'security'">
        <OverviewNews :news="home.news" :unconfirmed="home.unconfirmed" />
        <OverviewTeams v-if="home.teams" :teams="home.teams" />
        <section v-if="home.expiring">
          <h2>14 天內到期的接受風險</h2>
          <p v-if="!home.expiring.total">沒有即將到期的項目。</p>
          <AlertLines :items="home.expiring.items" />
          <p v-if="home.expiring.total > home.expiring.items.length"><RouterLink to="/alerts?state=accepted">查看全部 {{ home.expiring.total }} 筆</RouterLink></p>
        </section>
        <OverviewSources :sources="home.sources" />
        <OverviewInventory :inventory="home.inventory" />
      </template>
      <template v-else>
        <OverviewNews :news="home.news" :unconfirmed="home.unconfirmed" />
        <OverviewUpgrades v-if="home.upgrades && home.inventory.comparison !== 'missing'" :upgrades="home.upgrades" />
        <OverviewProgress class="progress" v-if="home.progress && home.inventory.comparison !== 'missing'" :progress="home.progress" />
        <OverviewInventory v-if="home.inventory.services" :inventory="home.inventory" />
        <OverviewSources :sources="home.sources" />
      </template>
    </div>
  </template>
</template>

<style scoped>
@media (min-width: 1120px) {
  .dashboard:has(.progress) { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); column-gap: 16px; }
  .dashboard :deep(section) { grid-column: 1 / -1; }
  .dashboard > section:first-child { grid-column: 1; }
  .dashboard > .progress { grid-area: 1 / 2; }
}
.dashboard :deep(section) { margin-top: 0; container-type: inline-size; }

.figures {
  display: grid; grid-template-columns: repeat(5, 1fr); margin: 16px 0; padding: 16px 0;
  background: var(--color-surface); border: 1px solid var(--rule); border-radius: var(--radius-md);
}
.figures div { position: relative; padding-inline: clamp(72px, 7vw, 92px) 8px; }
.figures div + div { border-left: 1px solid var(--rule); }
.figures dt { font-size: 14px; }
.figures svg {
  position: absolute; top: 50%; transform: translateY(-50%); left: clamp(14px, 2vw, 32px);
  width: 44px; height: 44px; padding: 11px; color: var(--accent); background: var(--color-brand-subtle);
  border-radius: var(--radius-md);
}
.figures div:nth-child(2) svg { color: #99500a; background: #fff4df; }
.figures div:nth-child(3) svg { color: #6359bb; background: #f1efff; }
.figures dd { font-size: 26px; font-weight: 650; }
.hot { color: #a32c18; }
@media (max-width: 900px) {
  .figures { grid-template-columns: repeat(2, 1fr); row-gap: 12px; }
  .figures div { padding-left: 56px; }
  .figures svg { width: 36px; height: 36px; left: 10px; padding: 8px; }
  .figures div:nth-child(odd) { border: none; }
  .figures div:last-child { grid-column: 1 / -1; }
}
</style>
