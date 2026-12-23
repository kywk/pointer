<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { usePaged } from './usePaged'
import { day, documentKinds } from './labels'

type Document = {
  id: number; kind: string; externalId: string; title: string; excerpt: string; publishedAt: string | null
  withdrawn: boolean; vulnerabilities: string[]; score: number | null; source: { name: string; trust: string }
}
const route = useRoute()
const router = useRouter()
const { page, items, busy, error, load, more } = usePaged<Document>('documents')
const query = shallowRef('')
const kind = shallowRef('')

// The address holds the filters, so results can be shared and revisited.
watch(() => route.query, q => {
  query.value = String(q.q ?? '')
  kind.value = String(q.kind ?? '')
  load({ q: query.value, kind: kind.value, vulnerability: String(q.vulnerability ?? '') })
}, { immediate: true })
function search() {
  router.push({ query: { q: query.value || undefined, kind: kind.value || undefined } })
}
</script>

<template>
  <h1>原始文件</h1>
  <p v-if="error" role="alert">{{ error }}</p>
  <section>
    <search>
      <form class="row filters" @submit.prevent="search">
        <label>關鍵字或 CVE<input v-model.trim="query" type="search" name="q" maxlength="200" autocorrect="off" spellcheck="false" /></label>
        <label>類型<select v-model="kind" name="kind">
          <option value="">全部</option>
          <option v-for="(name, value) in documentKinds" :key="value" :value="value">{{ name }}</option>
        </select></label>
        <button :disabled="busy">搜尋</button>
      </form>
    </search>
    <p class="muted">各來源的公告、已遭利用紀錄與報導原文，由新到舊。</p>
    <p v-if="route.query.vulnerability">僅列出 {{ route.query.vulnerability }} 的情資。<RouterLink to="/intelligence">顯示全部</RouterLink></p>
    <p v-if="page" class="muted" role="status">共 {{ page.total }} 筆情資</p>
    <p v-if="page && !page.total">{{ route.query.q || route.query.kind ? '找不到符合的情資。' : '尚未取得情資，請系統管理者啟用來源。' }}</p>
    <article v-for="item in items" :key="item.id" class="record">
      <RouterLink :to="'/intelligence/' + item.id"><strong>{{ item.title }}</strong></RouterLink>
      <p class="excerpt">{{ item.excerpt }}</p>
      <div class="row tags">
        <span class="tag">{{ documentKinds[item.kind] }}</span>
        <span v-if="item.withdrawn" class="tag">已撤回</span>
        <span v-if="item.score != null">CVSS {{ item.score.toFixed(1) }}</span>
        <span>{{ item.vulnerabilities.slice(0, 3).join('、') }}</span>
        <span>{{ item.source.name }} · {{ item.source.trust }} 級</span>
        <span>{{ day(item.publishedAt) }}</span>
      </div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>

<style scoped>
.excerpt { margin: .35rem 0; color: #41556d; }
</style>
