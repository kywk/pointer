<script setup lang="ts">
import { computed } from 'vue'
import type { Overview } from './reading'

const { bands } = defineProps<{ bands: Overview['severityBands'] }>()

const pct = (count: number) => (bands.total > 0 ? Math.round((count / bands.total) * 100) : 0)

const rows = computed(() => [
  { key: 'critical', label: '嚴重 9.0–10.0', count: bands.critical, ratio: pct(bands.critical), to: '/alerts?state=active&severity=critical', pillClass: 'tier-critical', barClass: 'bar-critical' },
  { key: 'high', label: '重 7.0–8.9', count: bands.high, ratio: pct(bands.high), to: '/alerts?state=active&severity=high', pillClass: 'tier-high', barClass: 'bar-high' },
  { key: 'medium', label: '中 4.0–6.9', count: bands.medium, ratio: pct(bands.medium), to: '/alerts?state=active&severity=medium', pillClass: 'tier-medium', barClass: 'bar-medium' },
  { key: 'low', label: '輕 0.1–3.9', count: bands.low, ratio: pct(bands.low), to: '/alerts?state=active&severity=low', pillClass: 'tier-low', barClass: 'bar-low' },
  { key: 'unscored', label: 'CVSS 未評分', count: bands.unscored, ratio: pct(bands.unscored), to: '/alerts?state=active&severity=unscored', pillClass: 'tier-unscored', barClass: 'bar-unscored' },
])
</script>

<template>
  <section aria-labelledby="overview-severity-title">
    <div class="row spread head">
      <h2 id="overview-severity-title">急迫性與嚴重度分數分布</h2>
      <span class="muted total-num">未結案共 {{ bands.total }} 筆</span>
    </div>

    <RouterLink to="/alerts?state=active&urgency=immediate" class="band-row immediate-row">
      <div class="row spread band-top">
        <span class="row band-label">
          <span class="tag tag-immediate">立即處理</span>
          <small class="muted">CVSS ≥ 9.0 或列入 KEV（含未評分）</small>
        </span>
        <span class="band-count">{{ bands.immediate }} 筆 <small>({{ pct(bands.immediate) }}%)</small></span>
      </div>
    </RouterLink>

    <ul class="band-list">
      <li v-for="row in rows" :key="row.key">
        <RouterLink :to="row.to" class="band-row">
          <div class="row spread band-top">
            <span class="tag score-pill" :class="row.pillClass">{{ row.label }}</span>
            <span class="band-count">{{ row.count }} 筆 <small>({{ row.ratio }}%)</small></span>
          </div>
          <div class="bar-track" aria-hidden="true">
            <div class="bar-fill" :class="row.barClass" :style="{ width: row.ratio + '%' }" />
          </div>
        </RouterLink>
      </li>
    </ul>
  </section>
</template>

<style scoped>
.head {
  margin-bottom: 12px;
}

.total-num,
.band-count {
  font-variant-numeric: tabular-nums;
}

.band-count {
  font-weight: 650;
}

.band-list {
  list-style: none;
  margin: 0;
  padding: 0;
}

.band-list li + li {
  border-top: 1px solid var(--rule);
}

.band-row {
  display: block;
  padding: 10px 6px;
  min-height: 44px;
  color: inherit;
  text-decoration: none;
  border-radius: var(--radius-sm);
}

.band-row:hover {
  background: var(--color-background);
}

.immediate-row {
  border-top: 1px solid var(--rule);
  border-bottom: 1px solid var(--rule);
  margin-bottom: 4px;
}

.band-label {
  gap: 8px;
}

.band-top {
  gap: 8px;
}

.bar-track {
  height: 7px;
  margin-top: 7px;
  border-radius: 999px;
  background: #edf1f6;
  overflow: hidden;
}

.bar-fill {
  height: 100%;
  border-radius: 999px;
}

.tag-immediate {
  color: #8d2a1b;
  background: #fde6de;
}

.tier-critical {
  color: #962c1d;
  background: #fce8e6;
}

.bar-critical {
  background: #962c1d;
}

.tier-high {
  color: #965800;
  background: #fff4d6;
}

.bar-high {
  background: #965800;
}

.tier-medium {
  color: #234a76;
  background: #e8eff8;
}

.bar-medium {
  background: #234a76;
}

.tier-low {
  color: #4a5a6d;
  background: #eef2f6;
}

.bar-low {
  background: #4a5a6d;
}

.tier-unscored {
  color: #58677a;
  background: #f1f4f8;
}

.bar-unscored {
  background: #58677a;
}
</style>
