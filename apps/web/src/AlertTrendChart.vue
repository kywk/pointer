<script setup lang="ts">
import { computed, shallowRef } from 'vue'
import { day } from './labels'
import { ticksFor } from './chart'
import type { TrendWeek } from './exposure'
import ChartFrame from './ChartFrame.vue'
import { locale, t } from './i18n'

const { weeks } = defineProps<{ weeks: TrendWeek[] }>()
const ticks = computed(() => ticksFor(Math.max(...weeks.map(w => w.unfinished))))
const selected = shallowRef<string>()
const chosen = computed(() => {
  const index = weeks.findIndex(w => w.from === selected.value)
  return index < 0 ? weeks.length - 1 : index
})
const shown = computed(() => weeks[chosen.value]!)
const points = computed(() => weeks.map((w, i) => ({ x: (i + .5) / weeks.length * 100, y: 100 - w.unfinished / ticks.value.at(-1)! * 100 })))
const line = computed(() => points.value.map(p => p.x + ',' + p.y).join(' '))
const area = computed(() => `${points.value[0]!.x},100 ${line.value} ${points.value.at(-1)!.x},100`)
// Moving between weeks changes the reading, but not the labels or the table.
const shortDate = computed(() => new Intl.DateTimeFormat(locale.value, { month: 'numeric', day: 'numeric' }))
const labels = computed(() => weeks.map(w => {
  const span = t('alerts.to', { from: day(w.from), to: day(w.to) })
  const end = new Date(w.to)
  return {
    span, end: Number.isNaN(end.getTime()) ? end.toString() : shortDate.value.format(end),
    description: t('alerts.openNewClosed', { span, unfinished: w.unfinished, opened: w.opened, closed: w.closed }),
  }
}))
</script>

<template>
  <ChartFrame v-if="weeks.length" :title="t('alerts.openAlertsAtTheEnd')" :ticks="ticks">
    <template #reading><strong>{{ t('alerts.open2', { unfinished: shown.unfinished }) }}</strong> {{ t('alerts.newAndClosedThisWeek', { opened: shown.opened, closed: shown.closed }) }}<div class="muted">{{ labels[chosen]!.span }}</div></template>
    <template #plot>
      <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true"><polygon :points="area" /><polyline :points="line" /></svg>
      <i class="dot" :style="{ left: points[chosen]!.x + '%', top: points[chosen]!.y + '%' }" />
      <div class="columns"><button v-for="(w, i) in weeks" :key="w.from" type="button" :class="{ chosen: i === chosen }" :aria-pressed="i === chosen" :aria-label="labels[i]!.description"
        @pointermove="selected = w.from" @focus="selected = w.from" @click="selected = w.from" /></div>
    </template>
    <template #labels><span v-for="(w, i) in weeks" :key="w.from" class="label"><span>{{ labels[i]!.end }}</span></span></template>
    <template #table>
      <table><thead><tr><th>{{ t('alerts.period') }}</th><th>{{ t('common.new') }}</th><th>{{ t('alerts.closed') }}</th><th>{{ t('alerts.openAtEnd') }}</th></tr></thead>
        <tbody><tr v-for="(w, i) in weeks" :key="w.from"><th scope="row">{{ labels[i]!.span }}</th><td>{{ w.opened }}</td><td>{{ w.closed }}</td><td>{{ w.unfinished }}</td></tr></tbody></table>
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
.label { flex: 1 1 0; min-width: 0; display: flex; justify-content: center; white-space: nowrap; }
@container (max-width: 336px) {
  .label:nth-child(odd) { visibility: hidden; }
}
</style>
