<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession, type Page } from './session'
import { messageOf } from './useTask'
import { time } from './labels'
import { categories, coverageStates, gapText, type Sbom } from './inventory'
import { buildText } from './exposure'
import RichText from './RichText'
import { t } from './i18n'

const { sboms } = defineProps<{ sboms: Page<Sbom> }>()
const session = useSession()
const id = Number(useRoute().params.id)
const found = shallowRef<Page<Sbom>>()
const error = shallowRef('')
watch(() => sboms, async () => {
  error.value = ''
  try {
    found.value = await session.api('services/' + id + '/sboms?current=true&limit=1')
  } catch (e) {
    error.value = messageOf(e)
  }
}, { immediate: true })
const latest = computed(() => found.value?.items[0])
const gaps = computed(() => latest.value?.coverage.filter(c => c.gaps.length) ?? [])
</script>

<template>
  <section class="ds-panel">
    <h2>{{ t('assets.sbomCompleteness') }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-else-if="!sboms.total">{{ t('assets.noSbomImportedYetThe') }}</p>
    <p v-else-if="found && !latest">{{ t('assets.thereIsSbomButNone', { count: sboms.total }) }}</p>
    <template v-else-if="latest">
      <p><RichText :text="t('assets.latestSbomComponentImportedSbom', { components: t('assets.component3', { count: latest.components }), createdAt: time(latest.createdAt), count: sboms.total })"><template #build><RouterLink :to="'/sboms/' + latest.id">{{ buildText(latest.build) }}</RouterLink></template></RichText></p>
      <p v-if="!gaps.length">{{ t('assets.allComponentCategoriesAreListed') }}</p>
      <ul v-if="gaps.length || latest.unlistedUnknown">
        <li v-for="c in gaps" :key="c.category"><strong>{{ categories[c.category] }}</strong> {{ t('assets.stateJoin', { state: coverageStates[c.state], list: c.gaps.map(gapText).join(t('common.separator')) }) }}</li>
        <li v-if="latest.unlistedUnknown"><RichText :text="t('assets.componentVersionIsOutsideThe', { count: latest.unlistedUnknown })"><template #link><RouterLink :to="{ path: '/assessments', query: { sbom: latest.id, verdict: 'undetermined' } }">{{ t('assets.viewAssessments') }}</RouterLink></template></RichText></li>
      </ul>
    </template>
  </section>
</template>

<style scoped>
ul { margin: 0; padding-left: 1.2rem; }
li { margin: .3rem 0; }
</style>
