<script setup lang="ts">
import { onMounted, onUnmounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useInbox } from './inbox'
import { messageOf } from './useTask'
import { recall, remember } from './recall'
import { unassessed } from './exposure'
import type { Overview } from './reading'
import AlertLines from './AlertLines.vue'
import DailyBrief from './DailyBrief.vue'
import OverviewFunnel from './OverviewFunnel.vue'
import OverviewHealth from './OverviewHealth.vue'
import OverviewInventory from './OverviewInventory.vue'
import OverviewNews from './OverviewNews.vue'
import OverviewProgress from './OverviewProgress.vue'
import OverviewSeverity from './OverviewSeverity.vue'
import OverviewSources from './OverviewSources.vue'
import OverviewTeams from './OverviewTeams.vue'
import OverviewUpgrades from './OverviewUpgrades.vue'
import SkeletonBlock from './SkeletonBlock.vue'

const session = useSession()
const inbox = useInbox()
const home = shallowRef(recall<Overview>(session.user, 'overview'))
const error = shallowRef('')
async function load() {
  try {
    home.value = await session.api('overview')
    remember(session.user, 'overview', home.value)
    error.value = ''
  } catch (e) { error.value = messageOf(e) }
}
// The page often stays open during the day. Coming back to it shows the
// current state without waiting for the next round.
const update = () => { if (document.visibilityState === 'visible') load() }
const timer = setInterval(update, 60000)
onMounted(() => {
  load()
  document.addEventListener('visibilitychange', update)
})
onUnmounted(() => {
  clearInterval(timer)
  document.removeEventListener('visibilitychange', update)
})
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">總覽</h1></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-if="!home && !error" class="ds-panel"><SkeletonBlock :rows="6" /></section>
  <template v-if="home">
    <OverviewHealth :health="home.health" :inventory="home.inventory" :sources="home.sources" />

    <div class="layer-1 ds-panel">
      <OverviewFunnel :funnel="home.funnel" :comparison="home.inventory.comparison" />
      <OverviewSeverity :bands="home.severityBands" />
    </div>

    <div class="layer-2 ds-grid">
      <section class="ds-panel priority-alerts">
        <div class="ds-panel-head">
          <h2>{{ home.role === 'security' ? '全公司嚴重與已遭利用告警' : '待處理告警' }}</h2>
          <RouterLink :to="home.role === 'security' ? '/alerts?urgency=immediate' : '/alerts'">查看全部</RouterLink>
        </div>
        <dl class="alert-strip">
          <div><dt>須立即處理</dt><dd :class="{ hot: home.alerts.immediate }">{{ home.alerts.immediate }}</dd></div>
          <div><dt>其他高風險</dt><dd>{{ home.alerts.other }}</dd></div>
          <div><dt>{{ home.role === 'security' ? '嚴重告警未接手' : '尚未接手' }}</dt><dd>{{ home.alerts.waiting }}</dd></div>
          <div><dt>由我負責</dt><dd><RouterLink to="/alerts?mine=1">{{ home.alerts.assigned }}</RouterLink></dd></div>
          <div><dt>未讀通知</dt><dd><RouterLink to="/notifications">{{ inbox.unread }}</RouterLink></dd></div>
        </dl>
        <p v-if="!home.alerts.items.length">{{ home.inventory.comparison === 'done' ? '目前沒有待處理的告警。' : unassessed[home.inventory.comparison] + '。' }}</p>
        <AlertLines :items="home.alerts.items" />
      </section>

      <div class="layer-2-side ds-grid">
        <template v-if="home.role === 'security'">
          <OverviewTeams v-if="home.teams" :teams="home.teams" />
          <section v-if="home.expiring" class="ds-panel">
            <h2>14 天內到期的接受風險</h2>
            <p v-if="!home.expiring.total">沒有即將到期的項目。</p>
            <AlertLines :items="home.expiring.items" />
            <p v-if="home.expiring.total > home.expiring.items.length"><RouterLink to="/alerts?state=accepted">查看全部 {{ home.expiring.total }} 筆</RouterLink></p>
          </section>
        </template>
        <template v-else>
          <OverviewProgress class="progress" v-if="home.progress && home.inventory.comparison !== 'missing'" :progress="home.progress" />
          <OverviewUpgrades v-if="home.upgrades && home.inventory.comparison !== 'missing'" :upgrades="home.upgrades" />
        </template>
      </div>
    </div>

    <div class="layer-3 ds-grid">
      <DailyBrief />
      <OverviewNews :news="home.news" :unconfirmed="home.unconfirmed" />
      <details v-if="home.health.status !== 'healthy'" class="health-details">
        <summary>檢視異常細節（清冊完整度與情資來源狀態）</summary>
        <div class="layer-3-extra ds-grid">
          <OverviewInventory v-if="home.role === 'security' || home.inventory.services" :inventory="home.inventory" />
          <OverviewSources :sources="home.sources" />
        </div>
      </details>
    </div>
  </template>
</template>

<style scoped>
.layer-2,
.layer-3 {
  margin-top: 16px;
}

.ds-grid > :deep(.ds-panel) {
  container-type: inline-size;
}

/* Both views read the same alerts, so they share one surface. */
.layer-1 {
  display: grid;
  gap: 24px;
}

.layer-1 > * {
  min-width: 0;
}

@media (min-width: 960px) {
  .layer-1 {
    grid-template-columns: minmax(0, 3fr) minmax(0, 2fr);
    gap: 0;
  }

  .layer-1 > :first-child {
    padding-right: 24px;
  }

  .layer-1 > :last-child {
    padding-left: 24px;
    border-left: 1px solid var(--rule);
  }
}

@media (min-width: 1120px) {
  .layer-2 {
    grid-template-columns: minmax(0, 2fr) minmax(0, 1fr);
    align-items: start;
  }
}

.alert-strip {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 8px;
  margin: 12px 0 4px;
  padding: 10px 0;
  border-top: 1px solid var(--rule);
  border-bottom: 1px solid var(--rule);
}

.alert-strip div {
  padding-inline: 8px;
}

.alert-strip div + div {
  border-left: 1px solid var(--rule);
}

.alert-strip dt {
  font-size: 12px;
}

.alert-strip dd {
  font-size: 18px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
}

.hot {
  color: light-dark(#a32c18, var(--ds-danger));
}

@media (max-width: 760px) {
  .alert-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
    row-gap: 10px;
  }

  .alert-strip div:nth-child(odd) {
    border-left: 0;
  }

  .alert-strip div:last-child {
    grid-column: 1 / -1;
    border-left: 0;
  }
}

.health-details {
  background: var(--color-surface);
  border: 1px solid var(--rule);
  border-radius: var(--radius-md);
  padding: 12px var(--gutter);
}

.health-details summary {
  cursor: pointer;
  font-weight: 600;
}

.layer-3-extra {
  margin-top: 12px;
}
</style>
