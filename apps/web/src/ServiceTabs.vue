<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import UiIcon from './UiIcon.vue'

// The pages of one service. Its tokens share the first page and its data.
const { serviceId, tokens = false } = defineProps<{ serviceId: number; tokens?: boolean }>()
const route = useRoute()
const tabs = computed(() => {
  const base = '/services/' + serviceId
  const list = [
    { to: base, name: '概況', icon: 'overview' },
    { to: base + '/sboms', name: '軟體清冊', icon: 'inventory' },
    { to: base + '/comparison', name: '比較清冊', icon: 'compare' },
    { to: base + '/deployments', name: '部署狀態', icon: 'server' },
  ]
  if (tokens) list.push({ to: base + '?view=tokens', name: 'CI/CD 推送權杖', icon: 'key' })
  return list
})
const here = computed(() => route.path + (tokens && route.query.view === 'tokens' ? '?view=tokens' : ''))
</script>

<template>
  <nav class="ds-tabs" aria-label="服務內容">
    <RouterLink v-for="tab in tabs" :key="tab.to" :to="tab.to" custom v-slot="{ href, navigate }">
      <a class="ds-tab" :href="href" :aria-current="tab.to === here ? 'page' : undefined" @click="navigate"><UiIcon :name="tab.icon" :size="16" />{{ tab.name }}</a>
    </RouterLink>
  </nav>
</template>
