<script setup lang="ts">
import { t } from './i18n'
// One chart with its legend, the figures of the chosen column, and a table that
// holds every value. Hover, focus and touch choose a column.
const { title, ticks } = defineProps<{ title: string; ticks: number[] }>()
defineSlots<{ legend?(): unknown; reading(): unknown; plot(): unknown; labels(): unknown; table(): unknown }>()

function move(event: KeyboardEvent) {
  if (!(event.target instanceof HTMLButtonElement) || event.altKey || event.ctrlKey || event.metaKey) return
  const buttons = Array.from((event.currentTarget as HTMLElement).querySelectorAll('button'))
  const index = buttons.indexOf(event.target)
  const next = { ArrowLeft: index - 1, ArrowRight: index + 1, Home: 0, End: buttons.length - 1 }[event.key]
  if (next === undefined) return
  event.preventDefault()
  buttons[(next + buttons.length) % buttons.length]?.focus()
}
</script>

<template>
  <figure>
    <figcaption>{{ title }}</figcaption>
    <div v-if="$slots.legend" class="row tags legend"><slot name="legend" /></div>
    <div class="reading"><slot name="reading" /></div>
    <div class="chart">
      <div class="axis" aria-hidden="true"><span v-for="t in ticks" :key="t" :style="{ bottom: t / ticks.at(-1)! * 100 + '%' }">{{ t }}</span></div>
      <div class="plot" @keydown="move">
        <i v-for="t in ticks" :key="t" class="line" :class="{ base: !t }" :style="{ bottom: t / ticks.at(-1)! * 100 + '%' }" />
        <slot name="plot" />
      </div>
      <div class="labels" aria-hidden="true"><slot name="labels" /></div>
    </div>
    <details><summary>{{ t('ui.viewAsTable') }}</summary><div class="scroll" tabindex="0" role="region" :aria-label="t('ui.table', { title })"><slot name="table" /></div></details>
  </figure>
</template>

<style scoped>
figure { margin: 1.2rem 0 0; }
figcaption { font-weight: 600; }
.legend { margin-top: 6px; }
.reading { min-height: 3.2rem; margin-top: .5rem; font-size: 13px; }
.chart { display: grid; grid-template-columns: 2.4rem 1fr; gap: .3rem .5rem; margin-top: .6rem; }
.axis, .plot { position: relative; height: 11rem; }
.axis span { position: absolute; right: 0; transform: translateY(50%); color: light-dark(#526780, var(--ds-dark-muted)); font-size: 12px; font-variant-numeric: tabular-nums; }
.line { position: absolute; inset-inline: 0; height: 1px; background: light-dark(#e4e9ef, var(--ds-dark-line)); }
.line.base { background: light-dark(#b3c0cf, var(--ds-dark-field)); }
.labels { container-type: inline-size; grid-column: 2; display: flex; color: light-dark(#526780, var(--ds-dark-muted)); font-size: 12px; }
details { margin-top: .6rem; }
summary { cursor: pointer; color: var(--accent); font-size: 13px; }
</style>
