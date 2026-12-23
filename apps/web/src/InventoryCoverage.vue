<script setup lang="ts">
import { computed } from 'vue'
import type { Page } from './session'
import { time } from './labels'
import { categories, coverageStates, gapText, type Sbom } from './inventory'
import { buildText } from './exposure'

const { sboms } = defineProps<{ sboms: Page<Sbom> }>()
const latest = computed(() => sboms.items.find(s => s.effective))
const gaps = computed(() => latest.value?.coverage.filter(c => c.gaps.length) ?? [])
</script>

<template>
  <section>
    <h2>清冊完整度</h2>
    <p v-if="!latest">尚無可用的清冊，風險尚未評估，不能視為安全。</p>
    <template v-else>
      <p>最新清冊 <RouterLink :to="'/sboms/' + latest.id">{{ buildText(latest.build) }}</RouterLink>，{{ latest.components }} 個元件，{{ time(latest.createdAt) }} 匯入。共 {{ sboms.total }} 份清冊。</p>
      <p v-if="!gaps.length">各類元件都已列出。</p>
      <ul v-else><li v-for="c in gaps" :key="c.category"><strong>{{ categories[c.category] }}</strong> {{ coverageStates[c.state] }}：{{ c.gaps.map(gapText).join('、') }}</li></ul>
    </template>
  </section>
</template>

<style scoped>
ul { margin: 0; padding-left: 1.2rem; }
li { margin: .3rem 0; }
</style>
