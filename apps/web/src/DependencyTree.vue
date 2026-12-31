<script setup lang="ts">
import { computed, shallowRef } from 'vue'
import type { Coverage } from './inventory'
import DependencyLevel from './DependencyLevel.vue'

const { sbomId, coverage } = defineProps<{ sbomId: number; coverage: Coverage[] }>()
const risk = shallowRef(false)
const direct = computed(() => coverage.find(c => c.category === 'direct')?.count ?? 0)
const unlinked = computed(() => coverage.find(c => c.category === 'unlinked')?.count ?? 0)
</script>

<template>
  <section class="ds-panel">
    <h2>相依關係</h2>
    <p v-if="!direct">相依資料不足。清冊沒有說明應用程式直接使用哪些套件，因此無法追溯元件由誰引入。</p>
    <template v-else>
      <label class="check ds-check"><input v-model="risk" type="checkbox" /> 只看通往漏洞的分支</label>
      <DependencyLevel :key="String(risk)" :sbom-id="sbomId" :risk="risk" />
    </template>
    <p v-if="unlinked" class="muted">另有 {{ unlinked }} 個元件未連到應用程式，請在下方元件清單以「相依資料不足」篩選。</p>
  </section>
</template>

<style scoped>
.check { margin: .8rem 0 .4rem; }
</style>
