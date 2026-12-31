<script setup lang="ts">
import type { Named } from './session'
import { t } from './i18n'

// Shows the project and service that a page belongs to.
const { project, service, page } = defineProps<{ project?: Named; service?: Named; page?: { to: string; name: string } }>()
</script>

<template>
  <nav class="trail" :aria-label="t('assets.breadcrumb')">
    <ol>
      <li><RouterLink to="/services">{{ t('assets.projectsAndServices') }}</RouterLink></li>
      <li v-if="project"><RouterLink :to="'/projects/' + project.id" :aria-current="service ? undefined : 'page'">{{ project.name }}</RouterLink></li>
      <li v-if="service"><RouterLink :to="'/services/' + service.id" :aria-current="page ? undefined : 'page'">{{ service.name }}</RouterLink></li>
      <li v-if="page"><RouterLink :to="page.to" aria-current="page">{{ page.name }}</RouterLink></li>
    </ol>
  </nav>
</template>

<style scoped>
.trail { margin-bottom: .6rem; font-size: 13px; }
ol { display: flex; flex-wrap: wrap; align-items: center; gap: .2rem .55rem; margin: 0; padding: 0; list-style: none; }
li { overflow-wrap: anywhere; }
a { display: inline-block; min-height: 24px; line-height: 24px; }
li + li::before { content: "/" / ""; margin-right: .55rem; color: light-dark(#526780, var(--ds-dark-muted)); }
[aria-current] { color: inherit; font-weight: 600; text-decoration: none; }
</style>
