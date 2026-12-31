<script setup lang="ts">
import { computed } from 'vue'
import type { Overview } from './reading'
import { unassessed } from './exposure'
import { t } from './i18n'

const { funnel, comparison } = defineProps<{
  funnel: Overview['funnel']
  comparison: Overview['inventory']['comparison']
}>()

const stages = computed(() => {
  const alertBase = Math.max(funnel.versionConfirmed, 1)
  const nonUsedCount = funnel.notUsed + funnel.pendingAnalysis
  const pct = (count: number, base: number) => `${Math.round((count / base) * 100)}%`
  return [
    {
      key: 'publicMajor',
      title: t('overview.majorPublicIntel'),
      detail: t('overview.cvss90OrIn'),
      count: funnel.publicMajor,
      ratio: funnel.publicMajor > 0 ? 100 : 0,
      share: t('overview.intelBaseline'),
      to: '/vulnerabilities?major=true',
      tone: 'public',
    },
    {
      key: 'versionConfirmed',
      title: t('overview.confirmedVersionMatches'),
      detail: t('overview.openAlerts2'),
      count: funnel.versionConfirmed,
      ratio: funnel.versionConfirmed > 0 ? 100 : 0,
      share: funnel.versionConfirmed > 0 ? '100%' : '0%',
      to: '/alerts?state=active',
      tone: 'version',
    },
    {
      key: 'codeUsed',
      title: t('overview.affectedCodeInUse'),
      detail: t('overview.usedPossiblyUsed', { used: funnel.used, possiblyUsed: funnel.possiblyUsed }),
      count: funnel.codeUsed,
      ratio: funnel.versionConfirmed > 0 ? Math.round((funnel.codeUsed / alertBase) * 100) : 0,
      share: funnel.versionConfirmed > 0 ? pct(funnel.codeUsed, alertBase) : '0%',
      to: '/alerts?state=active&codeUsage=used,possibly_used',
      tone: 'used',
    },
    {
      key: 'notUsedOrPending',
      title: t('overview.noUseFoundNotAnalyzed'),
      detail: t('overview.noUseFoundPendingOr', { notUsed: funnel.notUsed, pendingAnalysis: funnel.pendingAnalysis }),
      count: nonUsedCount,
      ratio: funnel.versionConfirmed > 0 ? Math.round((nonUsedCount / alertBase) * 100) : 0,
      share: funnel.versionConfirmed > 0 ? pct(nonUsedCount, alertBase) : '0%',
      to: '/alerts?state=active&codeUsage=not_used,undetermined,pending,unanalyzed',
      tone: 'muted',
    },
  ]
})
</script>

<template>
  <section aria-labelledby="overview-funnel-title">
    <div class="ds-panel-head">
      <h2 id="overview-funnel-title">{{ t('overview.riskFunnel') }}</h2>
      <span class="muted">{{ t('overview.selectALevelToOpen') }}</span>
    </div>
    <p v-if="comparison !== 'done'" role="status" class="warning incomplete-note">
      {{ t('overview.theseNumbersMayBeIncomplete', { comparison: unassessed[comparison] }) }}
    </p>
    <ol class="funnel-list">
      <li v-for="(stage, idx) in stages" :key="stage.key">
        <RouterLink :to="stage.to" class="funnel-link">
          <div class="row spread stage-top">
            <span class="stage-name">{{ idx + 1 }}. {{ stage.title }}</span>
            <span class="stage-count">{{ t('overview.count', { count: stage.count }) }} <small>({{ stage.share }})</small></span>
          </div>
          <div class="bar-track" aria-hidden="true">
            <div class="bar-fill" :class="'tone-' + stage.tone" :style="{ width: stage.ratio + '%' }" />
          </div>
          <div class="stage-detail muted">{{ stage.detail }}</div>
        </RouterLink>
      </li>
    </ol>
  </section>
</template>

<style scoped>
.incomplete-note {
  margin: 0 0 12px;
}

.funnel-list {
  list-style: none;
  margin: 0;
  padding: 0;
}

.funnel-list li + li {
  border-top: 1px solid var(--rule);
}

.funnel-link {
  display: block;
  padding: 12px 6px;
  min-height: 44px;
  color: inherit;
  text-decoration: none;
  border-radius: var(--radius-sm);
}

.funnel-link:hover {
  background: var(--color-background);
}

.stage-top {
  gap: 8px;
}

.stage-name {
  font-weight: 600;
}

.stage-count {
  font-weight: 700;
  font-variant-numeric: tabular-nums;
}

.bar-track {
  height: 6px;
  margin: 8px 0 6px;
  border-radius: 3px;
  background: light-dark(#edf1f6, var(--ds-dark-neutral));
  overflow: hidden;
}

.bar-fill {
  height: 100%;
  border-radius: 3px;
}

.tone-public {
  background: light-dark(#a9b5c3, var(--ds-dark-field));
}

.tone-version {
  background: light-dark(#7b8a9b, var(--ds-dark-muted));
}

.tone-used {
  background: light-dark(#8d2a1b, #ef7658);
}

.tone-muted {
  background: light-dark(#a9b5c3, var(--ds-dark-field));
}

.stage-detail {
  font-size: 13px;
  font-variant-numeric: tabular-nums;
}
</style>
