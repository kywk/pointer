<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { sections } from './navigation'
import InboxCount from './InboxCount.vue'

const session = useSession()
const route = useRoute()
const visible = computed(() => sections.map(s => ({ ...s, pages: s.pages.filter(p => !p.admin || session.admin) })).filter(s => s.pages.length))
const current = computed(() => visible.value.find(s => s.id === route.meta.section))
// A record keeps the mark of the list that it belongs to.
const mark = (to: string) => route.path === to ? 'page' : route.path.startsWith(to + '/') || route.meta.list === to ? 'true' : undefined
</script>

<template>
  <nav aria-label="主要導覽">
    <ul>
      <li v-for="s in visible" :key="s.id"><RouterLink :to="s.pages[0]!.to" custom v-slot="{ href, navigate }">
        <a :href="href" :class="{ current: s === current }" :aria-current="s !== current ? undefined : s.pages.length > 1 ? 'true' : mark(s.pages[0]!.to) ?? 'true'" @click="navigate">{{ s.name }}<InboxCount v-if="s.id === 'notifications'" /></a>
      </RouterLink></li>
    </ul>
  </nav>
  <nav v-if="current && current.pages.length > 1" class="pages" :aria-label="current.name">
    <ul><li v-for="p in current.pages" :key="p.to"><RouterLink :to="p.to" custom v-slot="{ href, navigate }">
      <a :href="href" :class="{ current: mark(p.to) }" :aria-current="mark(p.to)" @click="navigate">{{ p.name }}</a></RouterLink></li></ul>
  </nav>
</template>

<style scoped>
nav { background: white; border-bottom: 1px solid var(--rule); padding-inline: max(5vw, (100vw - 70rem) / 2); }
ul { display: flex; flex-wrap: wrap; gap: 0 1.5rem; margin: 0; padding: 0; list-style: none; }
a { display: block; text-decoration: none; padding-block: .9rem; color: #475d75; border-bottom: 3px solid transparent; }
.current { border-color: var(--accent); color: var(--accent); font-weight: 650; }
.pages { background: #f8fafd; font-size: .92rem; }
.pages a { padding-block: .55rem; border-bottom-width: 2px; }
</style>
