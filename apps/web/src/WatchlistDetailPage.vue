<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { usePaged } from './usePaged'
import { severities, termText, type Article, type Vulnerability, type Watchlist } from './reading'
import ArticleLines from './ArticleLines.vue'
import VulnerabilityLines from './VulnerabilityLines.vue'
import WatchlistEditor from './WatchlistEditor.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import { t } from './i18n'

const route = useRoute()
const router = useRouter()
const session = useSession()
const { run, busy, error } = useTask()
const list = shallowRef<Watchlist>()
const editing = shallowRef(false)
const removing = shallowRef(false)
const vulnerabilities = usePaged<Vulnerability>('vulnerabilities', 10)
const articles = usePaged<Article>('articles', 10)
function show() {
  editing.value = removing.value = false
  run(async () => {
    const id = String(route.params.id)
    list.value = await session.api('watchlists/' + id)
    await Promise.all([vulnerabilities.load({ watchlist: id }), articles.load({ watchlist: id })])
  })
}
watch(() => route.params.id, show, { immediate: true })
function remove() {
  run(async () => {
    await session.api('watchlists/' + list.value!.id, 'DELETE')
    await router.replace('/watchlists')
  })
}
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!list" class="ds-panel"><SkeletonBlock :rows="6" /></section>
  <template v-if="list">
    <header class="ds-head"><h1 class="ds-title">{{ list.name }}</h1>
      <div v-if="list.canManage && !editing" class="ds-actions"><button type="button" class="quiet" @click="editing = true">{{ t('intelligence.edit') }}</button>
        <button v-if="!removing" type="button" class="quiet" @click="removing = true">{{ t('intelligence.delete') }}</button>
        <template v-else><button type="button" class="primary" :disabled="busy" @click="remove">{{ t('intelligence.confirmDeletion') }}</button><button type="button" class="quiet" @click="removing = false">{{ t('intelligence.keep') }}</button></template></div>
      <div class="row tags"><span class="ds-status">{{ list.team ? t('intelligence.allMembersOf', { teamName: list.team.name }) : t('intelligence.personal') }}</span>
      <span v-for="term in list.terms" :key="term.kind + term.value">{{ termText(term) }}</span><span v-if="list.severity">{{ t('intelligence.severity2', { severity: severities[list.severity] }) }}</span>
      <span>{{ list.notify ? t('intelligence.notifyAboutNewIntel') : t('intelligence.noNotifications') }}</span><span v-if="list.team">{{ t('intelligence.createdBy', { createdByName: list.createdBy.name }) }}</span></div></header>
    <WatchlistEditor v-if="editing" :key="list.version" :list="list" @saved="show" @close="editing = false" />
    <p v-if="vulnerabilities.error.value || articles.error.value" role="alert">{{ vulnerabilities.error.value || articles.error.value }}</p>
    <section class="ds-panel">
      <h2>{{ t('intelligence.matchingVulnerabilities') }} <small v-if="vulnerabilities.page.value">{{ t('intelligence.total', { total: vulnerabilities.page.value.total }) }}</small></h2>
      <p v-if="vulnerabilities.page.value?.total === 0">{{ t('intelligence.noMatchingVulnerabilitiesYetNew') }}</p>
      <VulnerabilityLines :items="vulnerabilities.items.value" />
      <button v-if="vulnerabilities.page.value?.nextCursor" type="button" class="quiet" :disabled="vulnerabilities.busy.value" @click="vulnerabilities.more">{{ t('intelligence.loadMoreVulnerabilities') }}</button>
    </section>
    <section class="ds-panel">
      <h2>{{ t('intelligence.relatedArticles') }} <small v-if="articles.page.value">{{ t('intelligence.total2', { total: articles.page.value.total }) }}</small></h2>
      <p v-if="articles.page.value?.total === 0">{{ t('intelligence.noRelatedArticlesYet2') }}</p>
      <ArticleLines :items="articles.items.value" />
      <button v-if="articles.page.value?.nextCursor" type="button" class="quiet" :disabled="articles.busy.value" @click="articles.more">{{ t('intelligence.loadMoreArticles') }}</button>
    </section>
  </template>
</template>
