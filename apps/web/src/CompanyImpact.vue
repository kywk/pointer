<script setup lang="ts">
import { onMounted } from 'vue'
import { usePaged } from './usePaged'
import type { Impact } from './exposure'
import ServiceImpact from './ServiceImpact.vue'

// The only part of a vulnerability that differs between readers.
const { vulnerability } = defineProps<{ vulnerability: string }>()
const { page, items, busy, error, load, more } = usePaged<Impact>('vulnerabilities/' + encodeURIComponent(vulnerability) + '/impact', 10)
onMounted(() => load())
</script>

<template>
  <section>
    <div class="row spread"><h2>公司內部影響</h2>
      <RouterLink :to="{ path: '/assessments', query: { q: vulnerability } }">全部判定</RouterLink></div>
    <p v-if="error" role="alert">{{ error }}</p>
    <template v-if="page">
      <p v-if="!page.total">你可查看的服務沒有命中這個漏洞。尚未匯入清冊的服務風險尚未評估，不能視為安全。</p>
      <p v-else class="muted">{{ page.total }} 個你可查看的服務命中或曾經命中。</p>
      <ServiceImpact v-for="i in items" :key="i.service.id" :impact="i" />
      <button v-if="page.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多服務</button>
    </template>
  </section>
</template>
