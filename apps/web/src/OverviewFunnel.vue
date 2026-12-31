<script setup lang="ts">
import { computed } from 'vue'
import type { Overview } from './reading'
import { unassessed } from './exposure'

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
      title: '公開重大情資',
      detail: 'CVSS ≥ 9.0 或列入 KEV',
      count: funnel.publicMajor,
      ratio: funnel.publicMajor > 0 ? 100 : 0,
      share: '情資基數',
      to: '/vulnerabilities?major=true',
      tone: 'public',
    },
    {
      key: 'versionConfirmed',
      title: '版本確認命中',
      detail: '目前未結案告警',
      count: funnel.versionConfirmed,
      ratio: funnel.versionConfirmed > 0 ? 100 : 0,
      share: funnel.versionConfirmed > 0 ? '100%' : '0%',
      to: '/alerts?state=active',
      tone: 'version',
    },
    {
      key: 'codeUsed',
      title: '實際用到受影響範圍',
      detail: `確認使用 ${funnel.used} · 疑似使用 ${funnel.possiblyUsed}`,
      count: funnel.codeUsed,
      ratio: funnel.versionConfirmed > 0 ? Math.round((funnel.codeUsed / alertBase) * 100) : 0,
      share: funnel.versionConfirmed > 0 ? pct(funnel.codeUsed, alertBase) : '0%',
      to: '/alerts?state=active&codeUsage=used,possibly_used',
      tone: 'used',
    },
    {
      key: 'notUsedOrPending',
      title: '未發現使用／待分析',
      detail: `未發現使用 ${funnel.notUsed} · 待分析或無法判定 ${funnel.pendingAnalysis}`,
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
      <h2 id="overview-funnel-title">風險篩減漏斗</h2>
      <span class="muted">點擊各層進入對應清單</span>
    </div>
    <p v-if="comparison !== 'done'" role="status" class="warning incomplete-note">
      {{ unassessed[comparison] }}，漏斗數字可能尚未完整，不能視為零風險。
    </p>
    <ol class="funnel-list">
      <li v-for="(stage, idx) in stages" :key="stage.key">
        <RouterLink :to="stage.to" class="funnel-link">
          <div class="row spread stage-top">
            <span class="stage-name">{{ idx + 1 }}. {{ stage.title }}</span>
            <span class="stage-count">{{ stage.count }} 筆 <small>({{ stage.share }})</small></span>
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
