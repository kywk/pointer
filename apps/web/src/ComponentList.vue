<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { usePaged } from './usePaged'
import { useSession } from './session'
import { useTask } from './useTask'
import { categories, type Component, type Step } from './inventory'
import DependencyPaths from './DependencyPaths.vue'

type Detail = Component & { paths: Step[][]; parents: number }
const { sbomId } = defineProps<{ sbomId: number }>()
const session = useSession()
const { page, items, busy, error, load, more } = usePaged<Component>('sboms/' + sbomId + '/components', 50)
const { run, error: detailError } = useTask()
const query = shallowRef('')
const category = shallowRef('')
const open = shallowRef<Detail>()
onMounted(() => load())
const coordinate = (item: Component) =>
  item.purl ?? (item.identity.startsWith('name/') ? '缺少套件座標' : item.identity)
function toggle(item: Component) {
  if (open.value?.id === item.id) open.value = undefined
  else run(async () => { open.value = await session.api('sboms/' + sbomId + '/components/' + item.id) })
}
</script>

<template>
  <section class="ds-panel">
    <h2>元件</h2>
    <p v-if="error || detailError" role="alert">{{ error || detailError }}</p>
    <search>
      <form class="ds-toolbar filters" @submit.prevent="load({ q: query, category })">
        <label>名稱或套件座標<input v-model.trim="query" type="search" autocorrect="off" spellcheck="false" /></label>
        <label>類別<select v-model="category"><option value="">全部</option>
          <option v-for="(name, value) in categories" :key="value" :value="value">{{ name }}</option></select></label>
        <button :disabled="busy">篩選</button>
      </form>
    </search>
    <p v-if="page" class="muted" role="status">共 {{ page.total }} 個元件</p>
    <div v-for="item in items" :key="item.id" class="record">
      <div class="row spread">
        <div><strong>{{ item.name }}</strong> {{ item.version || '缺少版本' }}
          <div class="row tags"><span class="ds-status">{{ categories[item.category] }}</span>
            <span v-if="item.release">發行版 {{ item.release }}</span><span>{{ coordinate(item) }}</span><RouterLink v-if="item.category !== 'subject'" :to="'/components/' + item.softwareId">其他使用位置</RouterLink></div></div>
        <button type="button" class="quiet" :aria-expanded="open?.id === item.id" @click="toggle(item)">相依路徑</button>
      </div>
      <DependencyPaths v-if="open?.id === item.id" :paths="open.paths" :parents="open.parents" :component="open" />
    </div>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>
