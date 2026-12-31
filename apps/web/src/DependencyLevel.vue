<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { usePaged } from './usePaged'
import type { Dependency } from './exposure'
import SeverityBadge from './SeverityBadge.vue'
import UiIcon from './UiIcon.vue'

// One level of the tree. Lower levels load when somebody opens them. The same
// package may appear in several places, and a circle never opens by itself.
const { sbomId, risk, parent } = defineProps<{ sbomId: number; risk: boolean; parent?: Dependency }>()
const { page, items, busy, error, load, more } = usePaged<Dependency>('sboms/' + sbomId + '/dependencies', 50)
const open = ref(new Set<number>())
const toggle = (id: number) => { if (!open.value.delete(id)) open.value.add(id) }
onMounted(() => load({ parent: parent?.id, risk: risk ? '1' : undefined }))
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <p v-if="page && !page.total" class="muted">{{ risk ? '沒有通往漏洞的分支。' : '沒有下層套件。' }}</p>
  <ul :aria-label="parent ? parent.name + ' 的相依套件' : '應用程式的直接相依'">
    <li v-for="d in items" :key="d.id">
      <button v-if="d.children" type="button" class="quiet" :aria-expanded="open.has(d.id)" :aria-label="d.name + ' 的相依套件'" @click="toggle(d.id)"><UiIcon :name="open.has(d.id) ? 'down' : 'right'" :size="16" /></button><span v-else class="leaf" />
      <span class="name"><strong>{{ d.name }}</strong> {{ d.version || '缺少版本' }}</span>
      <SeverityBadge v-if="d.risk.confirmed" :score="d.risk.score" :kev="d.risk.kev" :prefix="d.risk.confirmed + ' 個漏洞，' + (d.risk.score === null ? '' : '最高 ')" />
      <span v-if="d.risk.suspected" class="ds-status">{{ d.risk.suspected }} 個疑似</span>
      <small v-if="d.leads && !d.risk.confirmed && !d.risk.suspected">下層有漏洞</small>
      <DependencyLevel v-if="open.has(d.id)" :sbom-id="sbomId" :risk="risk" :parent="d" />
    </li>
  </ul>
  <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
</template>

<style scoped>
ul { margin: .3rem 0; padding: 0; list-style: none; }
ul ul { margin-left: .7rem; padding-left: .8rem; border-left: 1px solid var(--rule); }
li { padding: .3rem 0; overflow-wrap: anywhere; }
li > button, .leaf { display: inline-grid; place-items: center; width: 28px; height: 28px; min-height: 28px; margin-right: 8px; padding: 0; border: 0; vertical-align: middle; }
.name { margin-right: .5rem; }
li > :is(.ds-status, .score, .kev) { margin-right: 6px; }
</style>
