<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { usePaged } from './usePaged'
import { categories } from './inventory'
import { componentChanges, type ComparedComponent } from './exposure'

const { serviceId, query } = defineProps<{ serviceId: number; query: string }>()
const { page, items, busy, error, load, more } = usePaged<ComparedComponent>('services/' + serviceId + '/comparison/components', 50)
const filter = shallowRef('')
const search = () => load({ ...Object.fromEntries(new URLSearchParams(query)), change: filter.value })
onMounted(search)
const versions = (list: string[]) => list.map(v => v || '缺少版本').join('、')
const change = (c: ComparedComponent) => c.change === 'changed' ? versions(c.from) + ' → ' + versions(c.to) : versions(c.to.length ? c.to : c.from)
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>元件差異</h2>
      <label class="pick">顯示<select v-model="filter" @change="search"><option value="">所有差異</option><option v-for="(name, value) in componentChanges" :key="value" :value="value">{{ name }}</option></select></label></div>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-if="page && !page.total" class="ds-empty">沒有符合的元件。</p>
    <article v-for="c in items" :key="c.id" class="record row spread">
      <div><strong>{{ c.name }}</strong><div class="row tags"><span class="ds-status">{{ componentChanges[c.change] }}</span><span>{{ categories[c.category] }}</span></div></div>
      <span>{{ change(c) }}</span>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>

<style scoped>
.pick { display: flex; align-items: center; gap: .6rem; }
.pick select { width: 180px; margin: 0; }
</style>
