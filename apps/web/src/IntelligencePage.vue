<script setup lang="ts">
import { watch } from 'vue'
import { useRoute } from 'vue-router'
import ListStatus from './ListStatus.vue'
import { useFilters } from './useFilters'
import { usePaged } from './usePaged'
import { day, documentKinds } from './labels'
import SeverityBadge from './SeverityBadge.vue'

type Document = {
  id: number; kind: string; externalId: string; title: string; excerpt: string; publishedAt: string | null
  withdrawn: boolean; vulnerabilities: string[]; score: number | null; source: { name: string; trust: string }
}
const route = useRoute()
const { page, items, busy, load, more, status } = usePaged<Document>('documents')
const { form, read, apply: search, filtered } = useFilters(['q', 'kind'])
watch(() => route.query, () => load({ ...form, vulnerability: read('vulnerability') }), { immediate: true })
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">原始文件</h1></header>
  <search>
    <form class="ds-toolbar filters" @submit.prevent="search">
      <label>關鍵字或 CVE<input v-model.trim="form.q" type="search" name="q" maxlength="200" autocorrect="off" spellcheck="false" /></label>
      <label>類型<select v-model="form.kind" name="kind">
        <option value="">全部</option>
        <option v-for="(name, value) in documentKinds" :key="value" :value="value">{{ name }}</option>
      </select></label>
      <button :disabled="busy">搜尋</button>
    </form>
  </search>
  <section class="ds-panel">
    <p class="muted">各來源的公告、已遭利用紀錄與報導原文，由新到舊。</p>
    <p v-if="route.query.vulnerability">僅列出 {{ route.query.vulnerability }} 的情資。<RouterLink to="/intelligence">顯示全部</RouterLink></p>
    <ListStatus v-bind="status" unit="筆情資" />
    <p v-if="page && !page.total" class="ds-empty">{{ filtered ? '找不到符合的情資。' : '尚未取得情資，請系統管理者啟用來源。' }}</p>
    <article v-for="item in items" :key="item.id" class="record">
      <RouterLink :to="'/intelligence/' + item.id"><strong>{{ item.title }}</strong></RouterLink>
      <p class="excerpt">{{ item.excerpt }}</p>
      <div class="row tags">
        <span class="ds-status">{{ documentKinds[item.kind] }}</span>
        <span v-if="item.withdrawn" class="ds-status">已撤回</span>
        <SeverityBadge v-if="item.kind !== 'article' || item.score !== null" :score="item.score" :kev="item.kind === 'kev'" :show-unscored="item.kind !== 'article'" />
        <span>{{ item.vulnerabilities.slice(0, 3).join('、') }}</span>
        <span>{{ item.source.name }} · {{ item.source.trust }} 級</span>
        <span>{{ day(item.publishedAt) }}</span>
      </div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>

<style scoped>
.excerpt { margin: .35rem 0; color: light-dark(#41556d, var(--ds-dark-muted)); }
</style>
