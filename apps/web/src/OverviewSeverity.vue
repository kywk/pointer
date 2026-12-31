<script setup lang="ts">
import { computed } from 'vue'
import type { Overview } from './reading'
import { t } from './i18n'

const { bands } = defineProps<{ bands: Overview['severityBands'] }>()

const pct = (count: number) => (bands.total > 0 ? Math.round((count / bands.total) * 100) : 0)

const rows = computed(() => [
  { key: 'critical', label: t('overview.critical90100'), count: bands.critical, ratio: pct(bands.critical), to: '/alerts?state=active&severity=critical', barClass: 'bar-critical' },
  { key: 'high', label: t('overview.high7089'), count: bands.high, ratio: pct(bands.high), to: '/alerts?state=active&severity=high', barClass: 'bar-high' },
  { key: 'medium', label: t('overview.medium4069'), count: bands.medium, ratio: pct(bands.medium), to: '/alerts?state=active&severity=medium', barClass: 'bar-medium' },
  { key: 'low', label: t('overview.low0139'), count: bands.low, ratio: pct(bands.low), to: '/alerts?state=active&severity=low', barClass: 'bar-low' },
  { key: 'unscored', label: t('common.cvssUnscored'), count: bands.unscored, ratio: pct(bands.unscored), to: '/alerts?state=active&severity=unscored', barClass: 'bar-unscored' },
])
</script>

<template>
  <section aria-labelledby="overview-severity-title">
    <div class="ds-panel-head">
      <h2 id="overview-severity-title">{{ t('overview.urgencyAndSeverityDistribution') }}</h2>
      <span class="muted total-num">{{ t('overview.open3', { total: bands.total }) }}</span>
    </div>

    <RouterLink to="/alerts?state=active&urgency=immediate" class="band-row immediate-row">
      <div class="row spread band-top">
        <span class="row band-label">
          <span class="ds-status" data-tone="danger">{{ t('overview.immediate') }}</span>
          <small class="muted">{{ t('overview.cvss90OrInKevIncluding') }}</small>
        </span>
        <span class="band-count">{{ t('overview.immediate2', { immediate: bands.immediate }) }} <small>({{ pct(bands.immediate) }}%)</small></span>
      </div>
    </RouterLink>

    <ul class="band-list">
      <li v-for="row in rows" :key="row.key">
        <RouterLink :to="row.to" class="band-row">
          <div class="row spread band-top">
            <span class="band-name">{{ row.label }}</span>
            <span class="band-count">{{ t('overview.count', { count: row.count }) }} <small>({{ row.ratio }}%)</small></span>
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
.total-num,
.band-count {
  font-variant-numeric: tabular-nums;
}

.band-count {
  font-weight: 700;
}

.band-name {
  font-weight: 600;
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
  border-block: 1px solid var(--rule);
  border-radius: 0;
}

.band-label {
  gap: 8px;
}

.band-top {
  gap: 8px;
}

.bar-track {
  height: 6px;
  margin-top: 7px;
  border-radius: 3px;
  background: light-dark(#edf1f6, var(--ds-dark-neutral));
  overflow: hidden;
}

.bar-fill {
  height: 100%;
  border-radius: 3px;
}

.bar-critical {
  background: light-dark(#962c1d, #ef7658);
}

.bar-high {
  background: light-dark(#965800, #e0a13c);
}

.bar-medium {
  background: light-dark(#234a76, #6ea8dc);
}

.bar-low {
  background: light-dark(#4a5a6d, #8797a8);
}

.bar-unscored {
  background: light-dark(#58677a, var(--ds-dark-field));
}
</style>
