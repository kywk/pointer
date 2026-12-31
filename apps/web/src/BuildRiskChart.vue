<script setup lang="ts">
import { computed, shallowRef } from 'vue'
import { time } from './labels'
import { ticksFor } from './chart'
import { buildText, runningText, type TrendBuild } from './exposure'
import ChartFrame from './ChartFrame.vue'

const { builds } = defineProps<{ builds: TrendBuild[] }>()
// From the baseline upwards. One hue, since severity is an order.
const levels = [
  { key: 'critical', name: '嚴重' }, { key: 'high', name: '重' }, { key: 'medium', name: '中' }, { key: 'low', name: '輕' }, { key: 'unscored', name: 'CVSS 未評分' },
] as const
const total = (b: TrendBuild) => levels.reduce((n, l) => n + b[l.key], 0)
const ticks = computed(() => ticksFor(Math.max(...builds.map(total))))
const chosen = shallowRef<number>()
const shown = computed(() => builds.find(b => b.id === chosen.value) ?? builds.at(-1)!)
const production = (b: TrendBuild) => b.running.some(r => r.production)
const figures = (b: TrendBuild) => levels.filter(l => b[l.key]).map(l => l.name + ' ' + b[l.key]).join('、') || '沒有已確認的漏洞'
const share = (n: number) => n / ticks.value.at(-1)! * 100 + '%'
</script>

<template>
  <ChartFrame title="各建置的已確認漏洞數" :ticks="ticks">
    <template #legend><span v-for="l in levels" :key="l.key" class="key"><i :class="l.key" />{{ l.name }}</span></template>
    <template #reading>
      <strong>{{ buildText(shown) }}</strong> 共 {{ total(shown) }} 個。{{ figures(shown) }}<template v-if="shown.kev">，其中 {{ shown.kev }} 個已遭利用</template><template v-if="shown.suspected">。另有 {{ shown.suspected }} 個疑似</template>
      <div class="muted">{{ time(shown.importedAt) }} 匯入 · {{ shown.running.map(runningText).join('、') || '沒有部署紀錄顯示正在運行' }}</div>
    </template>
    <template #plot>
      <div class="columns">
        <button v-for="b in builds" :key="b.id" type="button" :class="{ chosen: b === shown }" :aria-label="buildText(b) + '：' + figures(b)" @pointerenter="chosen = b.id" @focus="chosen = b.id" @click="chosen = b.id">
          <span class="stack" :style="{ height: share(total(b)) }"><template v-for="l in levels" :key="l.key"><i v-if="b[l.key]" :class="l.key" :style="{ flexGrow: b[l.key] }" /></template></span>
        </button>
      </div>
    </template>
    <template #labels><span v-for="b in builds" :key="b.id" class="label"><span>{{ b.version || b.name }}</span><b v-if="production(b)">正式</b></span></template>
    <template #table>
      <table><thead><tr><th>建置</th><th v-for="l in levels" :key="l.key">{{ l.name }}</th><th>疑似</th><th>已遭利用</th><th>運行位置</th></tr></thead>
        <tbody><tr v-for="b in builds" :key="b.id"><th scope="row"><RouterLink :to="'/sboms/' + b.sbomId">{{ buildText(b) }}</RouterLink></th><td v-for="l in levels" :key="l.key">{{ b[l.key] }}</td><td>{{ b.suspected }}</td><td>{{ b.kev }}</td>
          <td>{{ b.running.map(runningText).join('、') || '無紀錄' }}</td></tr></tbody></table>
    </template>
  </ChartFrame>
</template>

<style scoped>
.key { display: inline-flex; align-items: center; gap: .35rem; }
.key i { width: .7rem; height: .7rem; border-radius: 2px; }
.columns { position: absolute; inset: 0; display: flex; }
.columns button { flex: 1 1 0; min-width: 0; height: 100%; display: flex; align-items: flex-end; justify-content: center; padding: 0 2px; border: 0; background: none; border-radius: 0; cursor: pointer; }
.columns button:hover { filter: none; }
.columns .chosen { background: light-dark(#1458af12, #7db4f51f); }
.stack { display: flex; flex-direction: column-reverse; gap: 2px; width: min(100%, 1.5rem); border-radius: 4px 4px 0 0; overflow: hidden; }
.stack i { flex-basis: 0; min-height: 2px; }
.critical { background: light-dark(#0e3d7e, #d3e6fb); }
.high { background: light-dark(#1b64be, #8fc0f2); }
.medium { background: light-dark(#338ced, #5398dd); }
.low { background: light-dark(#84b9f3, #3f74ad); }
.unscored { background: light-dark(#a3aebb, var(--ds-dark-field)); }
.label { flex: 1 1 0; min-width: 0; text-align: center; }
.label span { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.label b { font-weight: 600; color: light-dark(#234a76, var(--ds-info)); }
@media (forced-colors: active) { i { forced-color-adjust: none; } }
</style>
