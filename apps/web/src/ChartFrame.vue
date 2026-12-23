<script setup lang="ts">
// One chart with its legend, the figures of the chosen column, and a table that
// holds every value. Hover, focus and touch choose a column.
const { title, ticks } = defineProps<{ title: string; ticks: number[] }>()
defineSlots<{ legend?(): unknown; reading(): unknown; plot(): unknown; labels(): unknown; table(): unknown }>()
</script>

<template>
  <figure>
    <figcaption>{{ title }}</figcaption>
    <div v-if="$slots.legend" class="row tags legend"><slot name="legend" /></div>
    <div class="reading"><slot name="reading" /></div>
    <div class="chart">
      <div class="axis" aria-hidden="true"><span v-for="t in ticks" :key="t" :style="{ bottom: t / ticks.at(-1)! * 100 + '%' }">{{ t }}</span></div>
      <div class="plot">
        <i v-for="t in ticks" :key="t" class="line" :class="{ base: !t }" :style="{ bottom: t / ticks.at(-1)! * 100 + '%' }" />
        <slot name="plot" />
      </div>
      <div class="labels" aria-hidden="true"><slot name="labels" /></div>
    </div>
    <details><summary>以表格查看</summary><div class="scroll" tabindex="0" role="region" :aria-label="title + '表格'"><slot name="table" /></div></details>
  </figure>
</template>

<style scoped>
figure { margin: 1.2rem 0 0; }
figcaption { font-weight: 600; }
.legend { margin-top: .4rem; }
.reading { min-height: 3.2rem; margin-top: .5rem; font-size: .92rem; }
.chart { display: grid; grid-template-columns: 2.4rem 1fr; gap: .3rem .5rem; margin-top: .6rem; }
.axis, .plot { position: relative; height: 11rem; }
.axis span { position: absolute; right: 0; transform: translateY(50%); color: #526780; font-size: .78rem; font-variant-numeric: tabular-nums; }
.line { position: absolute; inset-inline: 0; height: 1px; background: #e4e9ef; }
.line.base { background: #b3c0cf; }
.labels { grid-column: 2; display: flex; color: #526780; font-size: .78rem; }
details { margin-top: .6rem; }
summary { cursor: pointer; color: var(--accent); font-size: .92rem; }
</style>
