<script setup lang="ts" generic="T extends string">
import { computed, nextTick, useId, useTemplateRef } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import UiIcon from './UiIcon.vue'
import { useTabInView } from './useTabInView'

// One record, several tasks. Every part stays mounted, so that nothing that was
// typed is lost and a printed page holds the whole record. The address keeps
// the choice, so that a link can lead to one part.
const { tabs, label } = defineProps<{ label: string; tabs: readonly { id: T; name: string; title: string; icon: string }[] }>()
defineSlots<Record<T, () => unknown>>()
const route = useRoute()
const router = useRouter()
const uid = useId()
const list = useTemplateRef<HTMLElement>('list')
const selected = computed(() => tabs.find(tab => tab.id === route.query.tab)?.id ?? tabs[0]!.id)
useTabInView(list, selected)

function choose(id: T) {
  const query = { ...route.query, tab: id === tabs[0]!.id ? undefined : id }
  return router.replace({ query, hash: route.hash })
}
async function move(event: KeyboardEvent) {
  const now = tabs.findIndex(tab => tab.id === selected.value)
  const next = { ArrowLeft: now - 1, ArrowRight: now + 1, Home: 0, End: tabs.length - 1 }[event.key]
  if (next === undefined || event.altKey || event.ctrlKey || event.metaKey) return
  event.preventDefault()
  await choose(tabs[(next + tabs.length) % tabs.length]!.id)
  await nextTick()
  list.value?.querySelector<HTMLElement>('[aria-selected=true]')?.focus()
}
</script>

<template>
  <div ref="list" class="ds-tabs" role="tablist" :aria-label="label" @keydown="move">
    <button v-for="tab in tabs" :id="uid + '-tab-' + tab.id" :key="tab.id" type="button" class="ds-tab" role="tab"
      :aria-selected="tab.id === selected" :aria-controls="uid + '-' + tab.id" :tabindex="tab.id === selected ? 0 : -1"
      @click="choose(tab.id)"><UiIcon :name="tab.icon" :size="16" />{{ tab.name }}</button>
  </div>
  <div v-for="tab in tabs" v-show="tab.id === selected" :id="uid + '-' + tab.id" :key="tab.id" role="tabpanel" :aria-labelledby="uid + '-tab-' + tab.id">
    <h2 class="part">{{ tab.title }}</h2>
    <slot :name="tab.id" />
  </div>
</template>

<style scoped>
/* The tab already names the part on screen. */
@media screen {
  .part { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
}
@media print {
  .part { margin-bottom: 12px; }
}
</style>
