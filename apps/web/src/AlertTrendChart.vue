<script setup lang="ts">
import { computed, shallowRef } from 'vue'
import { day } from './labels'
import { ticksFor } from './chart'
import type { TrendWeek } from './exposure'
import ChartFrame from './ChartFrame.vue'
import { locale, t } from './i18n'

const { weeks } = defineProps<{ weeks: TrendWeek[] }>()
const ticks = computed(() => ticksFor(Math.max(...weeks.map(w => w.unfinished))))
const chosen = shallowRef(weeks.length - 1)
const shown = computed(() => weeks[chosen.value] ?? weeks.at(-1)!)
const points = computed(() => weeks.map((w, i) => ({ x: (i + .5) / weeks.length * 100, y: 100 - w.unfinished / ticks.value.at(-1)! * 100 })))
const line = computed(() => points.value.map(p => p.x + ',' + p.y).join(' '))
const area = computed(() => `${points.value[0]!.x},100 ${line.value} ${points.value.at(-1)!.x},100`)
const span = (w: TrendWeek) => t('alerts.to', { from: day(w.from), to: day(w.to) })
const short = (value: string) => new Date(value).toLocaleDateString(locale.value, { month: 'numeric', day: 'numeric' })
</script>

<template>
  <ChartFrame :title="t('alerts.openAlertsAtTheEnd')" :ticks="ticks">
    <template #reading><strong>{{ t('alerts.open2', { unfinished: shown.unfinished }) }}</strong> {{ t('alerts.newAndClosedThisWeek', { opened: shown.opened, closed: shown.closed }) }}<div class="muted">{{ span(shown) }}</div></template>
    <template #plot>
      <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true"><polygon :points="area" /><polyline :points="line" /></svg>
      <i class="dot" :style="{ left: points[chosen]!.x + '%', top: points[chosen]!.y + '%' }" />
      <div class="columns"><button v-for="(w, i) in weeks" :key="w.from" type="button" :class="{ chosen: i === chosen }" :aria-label="t('alerts.openNewClosed', { span: span(w), unfinished: w.unfinished, opened: w.opened, closed: w.closed })"
        @pointerenter="chosen = i" @focus="chosen = i" @click="chosen = i" /></div>
    </template>
    <template #labels><span v-for="w in weeks" :key="w.from" class="label">{{ short(w.to) }}</span></template>
    <template #table>
      <table><thead><tr><th>{{ t('alerts.period') }}</th><th>{{ t('common.new') }}</th><th>{{ t('alerts.closed') }}</th><th>{{ t('alerts.openAtEnd') }}</th></tr></thead>
        <tbody><tr v-for="w in weeks" :key="w.from"><th scope="row">{{ span(w) }}</th><td>{{ w.opened }}</td><td>{{ w.closed }}</td><td>{{ w.unfinished }}</td></tr></tbody></table>
    </template>
  </ChartFrame>
</template>

<style scoped>
svg { position: absolute; inset: 0; width: 100%; height: 100%; overflow: visible; }
polyline { fill: none; stroke: light-dark(#257de0, #6db0f7); stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; vector-effect: non-scaling-stroke; }
polygon { fill: light-dark(#257de0, #6db0f7); opacity: .1; }
.dot { position: absolute; width: 10px; height: 10px; border-radius: 50%; background: light-dark(#257de0, #6db0f7); box-shadow: 0 0 0 2px light-dark(white, var(--ds-dark-surface)); transform: translate(-50%, -50%); }
.columns { position: absolute; inset: 0; display: flex; }
.columns button { position: relative; flex: 1 1 0; min-width: 0; height: 100%; padding: 0; border: 0; background: none; border-radius: 0; cursor: pointer; }
.columns button:hover { filter: none; }
.columns .chosen::before { content: ''; position: absolute; inset-block: 0; left: 50%; width: 1px; background: light-dark(#8a9bb0, var(--ds-dark-field)); }
.label { flex: 1 1 0; min-width: 0; text-align: center; }
</style>
