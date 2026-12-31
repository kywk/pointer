<script setup lang="ts">
import { watch } from 'vue'
import { useRoute } from 'vue-router'
import ListStatus from './ListStatus.vue'
import { useFilters } from './useFilters'
import { usePaged } from './usePaged'
import type { Article } from './reading'
import ArticleLines from './ArticleLines.vue'
import { t } from './i18n'

const route = useRoute()
const { page, items, busy, load, more, status } = usePaged<Article>('articles')
const { form, apply: search, filtered } = useFilters(['q', 'unconfirmed'])
watch(() => route.query, () => load({ ...form }), { immediate: true })
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('intelligence.securityNews') }}</h1></header>
  <search>
    <form class="ds-toolbar filters" @submit.prevent="search">
      <label>{{ t('intelligence.keyword') }}<input v-model.trim="form.q" type="search" name="q" maxlength="200" autocorrect="off" spellcheck="false" /></label>
      <label class="check ds-check"><input v-model="form.unconfirmed" type="checkbox" true-value="1" false-value="" /> {{ t('intelligence.onlyUnconfirmedIntel') }}</label>
      <button :disabled="busy">{{ t('intelligence.search') }}</button>
    </form>
  </search>
  <section class="ds-panel">
    <p class="muted">{{ t('intelligence.unconfirmedMeansOnlyTheMedia') }}</p>
    <ListStatus v-bind="status" unit="articles" />
    <p v-if="page && !page.total" class="ds-empty">{{ filtered ? t('intelligence.noMatchingArticles') : t('intelligence.noNewsYetAskA') }}</p>
    <ArticleLines :items="items" />
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
  </section>
</template>
