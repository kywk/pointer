<script setup lang="ts">
import type { Step } from './inventory'

defineProps<{ paths: Step[][]; parents: number; component: { name: string; version: string; category: string } }>()
</script>

<template>
  <p v-if="component.category === 'subject'">這是清冊描述的應用程式。</p>
  <p v-else-if="!paths.length">相依資料不足，清冊未說明由哪個套件引入。</p>
  <template v-else>
    <ul class="paths">
      <li v-for="path in paths" :key="path.at(-1)!.id">
        <template v-for="step in path" :key="step.id">{{ step.name }} {{ step.version }} → </template><strong>{{ component.name }} {{ component.version }}</strong>
      </li>
    </ul>
    <small v-if="parents > paths.length">共由 {{ parents }} 個套件引入，僅列出 {{ paths.length }} 條最短路徑。</small>
  </template>
</template>

<style scoped>
.paths { margin: .6rem 0 0; padding-left: 1.2rem; overflow-wrap: anywhere; }
</style>
