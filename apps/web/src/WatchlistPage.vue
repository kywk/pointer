<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useRouter } from 'vue-router'
import { usePaged } from './usePaged'
import { severities, termText, type Watchlist } from './reading'
import WatchlistEditor from './WatchlistEditor.vue'
import ListStatus from './ListStatus.vue'
import { t } from './i18n'

const router = useRouter()
const { page, items, busy, load, more, status } = usePaged<Watchlist>('watchlists')
const adding = shallowRef(false)
onMounted(() => load({}))
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('intelligence.watchlists') }}</h1><button v-if="!adding" type="button" class="primary" @click="adding = true">{{ t('intelligence.addWatchlist') }}</button></header>
  <WatchlistEditor v-if="adding" @saved="id => router.push('/watchlists/' + id)" @close="adding = false" />
  <section class="ds-panel">
    <p class="muted">{{ t('intelligence.followThePublicIntelThat') }}</p>
    <ListStatus v-bind="status" unit="watchlists" />
    <p v-if="page && !page.total" class="ds-empty">{{ t('intelligence.noWatchlistsYetYouCan') }}</p>
    <article v-for="w in items" :key="w.id" class="record">
      <RouterLink :to="'/watchlists/' + w.id"><strong>{{ w.name }}</strong></RouterLink>
      <div class="row tags">
        <span class="ds-status">{{ w.team ? w.team.name : t('intelligence.personal') }}</span>
        <span v-for="term in w.terms.slice(0, 5)" :key="term.kind + term.value">{{ termText(term) }}</span><span v-if="w.terms.length > 5">{{ t('intelligence.more', { terms: w.terms.length - 5 }) }}</span>
        <span v-if="w.severity">{{ t('intelligence.severity2', { severity: severities[w.severity] }) }}</span><span v-if="!w.notify">{{ t('intelligence.noNotifications') }}</span>
      </div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
  </section>
</template>
