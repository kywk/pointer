<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { usePaged } from './usePaged'
import { useSession } from './session'
import { useTask } from './useTask'
import { categories, type Component, type Step } from './inventory'
import DependencyPaths from './DependencyPaths.vue'
import { t } from './i18n'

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
  item.purl ?? (item.identity.startsWith('name/') ? t('assets.noPackageCoordinates') : item.identity)
function toggle(item: Component) {
  if (open.value?.id === item.id) open.value = undefined
  else run(async () => { open.value = await session.api('sboms/' + sbomId + '/components/' + item.id) })
}
</script>

<template>
  <section class="ds-panel">
    <h2>{{ t('assets.components') }}</h2>
    <p v-if="error || detailError" role="alert">{{ error || detailError }}</p>
    <search>
      <form class="ds-toolbar filters" @submit.prevent="load({ q: query, category })">
        <label>{{ t('assets.nameOrPackageCoordinates') }}<input v-model.trim="query" type="search" autocorrect="off" spellcheck="false" /></label>
        <label>{{ t('assets.category') }}<select v-model="category"><option value="">{{ t('common.all') }}</option>
          <option v-for="(name, value) in categories" :key="value" :value="value">{{ name }}</option></select></label>
        <button :disabled="busy">{{ t('common.filter') }}</button>
      </form>
    </search>
    <p v-if="page" class="muted" role="status">{{ t('assets.component2', { total: page.total }) }}</p>
    <div v-for="item in items" :key="item.id" class="record">
      <div class="row spread">
        <div><strong>{{ item.name }}</strong> {{ item.version || t('common.noVersion') }}
          <div class="row tags"><span class="ds-status">{{ categories[item.category] }}</span>
            <span v-if="item.release">{{ t('assets.release', { release: item.release }) }}</span><span>{{ coordinate(item) }}</span><RouterLink v-if="item.category !== 'subject'" :to="'/components/' + item.softwareId">{{ t('assets.otherLocations') }}</RouterLink></div></div>
        <button type="button" class="quiet" :aria-expanded="open?.id === item.id" @click="toggle(item)">{{ t('assets.dependencyPaths') }}</button>
      </div>
      <DependencyPaths v-if="open?.id === item.id" :paths="open.paths" :parents="open.parents" :component="open" />
    </div>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
  </section>
</template>
