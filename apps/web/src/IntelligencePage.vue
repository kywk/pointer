<script setup lang="ts">
import { watch } from 'vue'
import { useRoute } from 'vue-router'
import ListStatus from './ListStatus.vue'
import { useFilters } from './useFilters'
import { usePaged } from './usePaged'
import { day, documentKinds } from './labels'
import SeverityBadge from './SeverityBadge.vue'
import { t } from './i18n'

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
  <header class="ds-head"><h1 class="ds-title">{{ t('intelligence.sourceDocuments') }}</h1></header>
  <search>
    <form class="ds-toolbar filters" @submit.prevent="search">
      <label>{{ t('intelligence.keywordOrCve') }}<input v-model.trim="form.q" type="search" name="q" maxlength="200" autocorrect="off" spellcheck="false" /></label>
      <label>{{ t('common.type') }}<select v-model="form.kind" name="kind">
        <option value="">{{ t('common.all') }}</option>
        <option v-for="(name, value) in documentKinds" :key="value" :value="value">{{ name }}</option>
      </select></label>
      <button :disabled="busy">{{ t('intelligence.search') }}</button>
    </form>
  </search>
  <section class="ds-panel">
    <p class="muted">{{ t('intelligence.advisoriesExploitationRecordsAndArticles') }}</p>
    <p v-if="route.query.vulnerability">{{ t('intelligence.showingOnlyIntelOn', { vulnerability: String(route.query.vulnerability) }) }}<RouterLink to="/intelligence">{{ t('intelligence.showAll') }}</RouterLink></p>
    <ListStatus v-bind="status" unit="documents" />
    <p v-if="page && !page.total" class="ds-empty">{{ filtered ? t('intelligence.noMatchingIntel') : t('intelligence.noIntelYetAskA') }}</p>
    <article v-for="item in items" :key="item.id" class="record">
      <RouterLink :to="'/intelligence/' + item.id"><strong>{{ item.title }}</strong></RouterLink>
      <p class="excerpt">{{ item.excerpt }}</p>
      <div class="row tags">
        <span class="ds-status">{{ documentKinds[item.kind] }}</span>
        <span v-if="item.withdrawn" class="ds-status">{{ t('intelligence.withdrawn') }}</span>
        <SeverityBadge v-if="item.kind !== 'article' || item.score !== null" :score="item.score" :kev="item.kind === 'kev'" :show-unscored="item.kind !== 'article'" />
        <span>{{ item.vulnerabilities.slice(0, 3).join(t('common.separator')) }}</span>
        <span>{{ t('intelligence.level', { sourceName: item.source.name, trust: item.source.trust }) }}</span>
        <span>{{ day(item.publishedAt) }}</span>
      </div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
  </section>
</template>

<style scoped>
.excerpt { margin: .35rem 0; color: light-dark(#41556d, var(--ds-dark-muted)); }
</style>
