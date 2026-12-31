<script setup lang="ts">
import { day } from './labels'
import { vulnerabilityPath, type Article } from './reading'

const { items, brief = false } = defineProps<{ items: Article[]; brief?: boolean }>()
</script>

<template>
  <article v-for="a in items" :key="a.id" class="record">
    <RouterLink :to="'/intelligence/' + a.id"><strong>{{ a.digest?.title ?? a.title }}</strong></RouterLink>
    <div v-if="a.digest" class="muted original">{{ a.title }}</div>
    <p v-if="!brief && (a.digest || a.excerpt)" class="excerpt">{{ a.digest?.summary ?? a.excerpt }}</p>
    <div class="row tags">
      <span v-if="a.digest" class="ds-status">AI 產出標題{{ brief ? '' : '與摘要' }}</span><span v-if="a.unconfirmed" class="ds-status">待確認</span><span v-if="a.withdrawn" class="ds-status">已撤回</span>
      <span>{{ a.source.name }} · {{ a.source.trust }} 級</span><span>{{ day(a.at) }}</span>
      <RouterLink v-for="v in a.vulnerabilities.slice(0, 4)" :key="v.key" :to="vulnerabilityPath(v.key)">{{ v.key }}</RouterLink>
      <span v-if="a.vulnerabilities.length > 4">另有 {{ a.vulnerabilities.length - 4 }} 個漏洞</span>
    </div>
  </article>
</template>

<style scoped>
.original { overflow-wrap: anywhere; }
.excerpt { margin: .35rem 0; color: light-dark(#41556d, var(--ds-dark-muted)); }
</style>
