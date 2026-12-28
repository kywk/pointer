<script setup lang="ts">
const { name, size = 20 } = defineProps<{ name: string; size?: number }>()
const paths: Record<string, string> = {
  overview: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  intelligence: 'M12 22s9-4 9-12V5l-9-3-9 3v5c0 8 9 12 9 12ZM8 12l3 3 5-6',
  inventory: 'M12 2 2 7v10l10 5 10-5V7ZM2 7l10 5 10-5M12 12v10M7 4.5l10 5',
  alerts: 'M12 3 2 21h20ZM12 10v4m0 3v.2',
  notifications: 'M5 10a7 7 0 0 1 14 0q0 5 2 7H3q2-2 2-7M10 21h4M12 2v1',
  administration: 'M3 7h4m4 0h10M3 17h10m4 0h4M7 5h4v4H7zM13 15h4v4h-4z',
  clock: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM12 6v6l4 2',
  user: 'M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0ZM4 21v-2a8 6 0 0 1 16 0v2',
  office: 'M2 21h20M5 21V3h10v18m0-12h5v12M9 7h2m-2 4h2m-2 4h2',
  menu: 'M3 5h18M3 12h18M3 19h18',
  down: 'M6 9l6 6 6-6',
  up: 'M18 15l-6-6-6 6',
  close: 'M18 6 6 18M6 6l12 12',
  more: 'M12 12m-1 0a1 1 0 1 0 2 0a1 1 0 1 0-2 0M19 12m-1 0a1 1 0 1 0 2 0a1 1 0 1 0-2 0M5 12m-1 0a1 1 0 1 0 2 0a1 1 0 1 0-2 0',
  'panel-close': 'M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2ZM9 3v18m6-12-3 3 3 3',
  'panel-open': 'M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2ZM9 3v18m4-12 3 3-3 3',
  lock: 'M5 10h14v11H5ZM8 10V7a4 4 0 0 1 8 0v3m-4 5v2',
  logout: 'M10 3H3v18h7M8 12h13m-5-5 5 5-5 5',
}
</script>

<template>
  <svg aria-hidden="true" :width="size" :height="size" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"><path :d="paths[name]" /></svg>
</template>
