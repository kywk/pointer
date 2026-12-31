<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession } from './session'
import { usePaged } from './usePaged'
import { useTask } from './useTask'
import { time } from './labels'
import { kindNames, type Kind, type OrganizationItem } from './organization'
import OrganizationEditor from './OrganizationEditor.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import { t } from './i18n'

const { kind } = defineProps<{ kind: Kind }>()
const emit = defineEmits<{ changed: [] }>()
const session = useSession()
const { page, items, busy, error, load, more } = usePaged<OrganizationItem>('organization/' + kind)
const { run, busy: saving, error: failure } = useTask()
const query = shallowRef('')
const state = shallowRef('active')
const editing = shallowRef<number>()
function search() {
  editing.value = undefined
  return load({ q: query.value, state: state.value })
}
async function saved() {
  await search()
  emit('changed')
}
function enable(item: OrganizationItem) {
  run(async () => {
    await session.api(kind + '/' + item.id + '/state', 'PUT', { version: item.version, enabled: true })
    await saved()
  })
}
onMounted(search)
</script>

<template>
  <form class="ds-toolbar filters" @submit.prevent="search">
    <label>{{ t('assets.search', { kind: kindNames[kind] }) }}<input v-model.trim="query" type="search" /></label>
    <label>{{ t('assets.status') }}<select v-model="state" @change="search"><option value="active">{{ t('assets.enabled') }}</option><option value="disabled">{{ t('assets.disabled') }}</option></select></label>
    <button class="quiet" :disabled="busy">{{ t('assets.search2') }}</button>
  </form>
  <p v-if="error || failure" role="alert">{{ error || failure }}</p>
  <SkeletonBlock v-if="busy && !page" :rows="2" />
  <p v-if="page && !page.total" class="ds-empty">{{ t('assets.noMatching', { kind: kindNames[kind] }) }}</p>
  <template v-for="item in items" :key="item.id">
    <article class="record row spread">
      <div><strong :id="kind + '-' + item.id">{{ item.name }}</strong> <small>#{{ item.id }}</small>
        <div v-if="item.team || item.disabledAt" class="muted">{{ [item.team?.name, item.project && t('assets.project', { projectName: item.project.name }), item.disabledAt && t('assets.disabled2', { disabledAt: time(item.disabledAt) })].filter(Boolean).join(' · ') }}</div></div>
      <button v-if="!item.disabledAt" type="button" class="quiet" :aria-describedby="kind + '-' + item.id" @click="editing = item.id">{{ t('assets.manage2') }}</button>
      <button v-else-if="item.canManage" type="button" class="quiet" :disabled="saving" :aria-describedby="kind + '-' + item.id" @click="enable(item)">{{ t('assets.enable') }}</button>
    </article>
    <OrganizationEditor v-if="editing === item.id" :kind="kind" :item="item" @saved="saved" @close="editing = undefined" />
  </template>
  <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
</template>

<style scoped>
form { margin-top: 1rem; }
</style>
