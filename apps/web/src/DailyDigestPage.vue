<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { usePaged } from './usePaged'
import { dayName, type DailyDigest, type PublicDigest } from './digest'
import DigestText from './DigestText.vue'
import RichText from './RichText'
import { t } from './i18n'

const route = useRoute()
const session = useSession()
const { run, error } = useTask()
const { page, items, busy, error: listError, load, more } = usePaged<DailyDigest>('digests')
const item = shallowRef<PublicDigest>()
const earlier = computed(() => items.value.filter(d => d.id !== item.value?.id))
load({})
// Without a number in the address, the page opens the latest day.
const wanted = computed(() => Number(route.params.id) || page.value?.items[0]?.id)
watch(wanted, id => {
  item.value = undefined
  if (id) run(async () => { item.value = await session.api('digests/' + id) })
}, { immediate: true })
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('intelligence.dailyPublicIntel2', { day: route.params.id && item ? ' · ' + dayName(item.day!) : '' }) }}</h1></header>
  <p v-if="error || listError" role="alert">{{ error || listError }}</p>
  <p class="muted"><RichText :text="t('intelligence.aiOnlyUsesPublicDocuments')"><template #link><RouterLink to="/alerts">{{ t('intelligence.alerts') }}</RouterLink></template></RichText></p>
  <section v-if="page && !page.total && !item" class="ds-panel"><p><RichText :text="t('intelligence.noDailyBriefYetOnce')"><template #link><RouterLink to="/news">{{ t('intelligence.securityNews') }}</RouterLink></template></RichText></p></section>
  <section v-if="item" class="ds-panel">
    <p class="muted day">{{ dayName(item.day!) }}</p>
    <div class="row"><h2>{{ item.title }}</h2><span class="ds-status">{{ t('intelligence.aiGenerated') }}</span></div>
    <DigestText :digest="item" :list="t('intelligence.topics')" />
  </section>
  <section v-if="earlier.length" class="ds-panel">
    <h2>{{ t('intelligence.otherDates') }}</h2>
    <article v-for="d in earlier" :key="d.id" class="record"><RouterLink :to="'/daily/' + d.id"><strong>{{ dayName(d.day) }}</strong></RouterLink><div>{{ d.title }}</div></article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
  </section>
</template>

<style scoped>
.day { margin: 0 0 .3rem; }
.row { gap: .7rem; }
</style>
