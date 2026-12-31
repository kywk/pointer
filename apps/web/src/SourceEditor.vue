<script setup lang="ts">
import { shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { sourceKinds } from './labels'
import type { Source } from './SourcePage.vue'
import { t } from './i18n'

const { source, trust } = defineProps<{ source?: Source; trust?: boolean }>()
const emit = defineEmits<{ saved: []; close: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const name = shallowRef('')
const kind = shallowRef('feed')
const url = shallowRef('')
const hosts = shallowRef('')
const minutes = shallowRef(source?.intervalMinutes ?? 60)
const enabled = shallowRef(source?.enabled ?? true)
const level = shallowRef('')
const reason = shallowRef('')
function save() {
  run(async () => {
    if (source && trust) {
      await session.api('sources/' + source.id + '/trust-reviews', 'POST', { level: level.value, reason: reason.value })
    } else if (source) {
      await session.api('sources/' + source.id, 'PUT', { version: source.version, enabled: enabled.value, intervalMinutes: minutes.value })
    } else {
      await session.api('sources', 'POST', {
        name: name.value, kind: kind.value, url: url.value, intervalMinutes: minutes.value,
        redirectHosts: hosts.value.split(/[,，\s]+/).filter(Boolean),
      })
    }
    emit('saved')
  })
}
</script>

<template>
  <section class="ds-panel">
    <h2 id="source-form">{{ !source ? t('intelligence.addSource') : source.name + (trust ? t('intelligence.requestATrustLevelChange') : t('intelligence.changeSchedule')) }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <form aria-labelledby="source-form" @submit.prevent="save">
      <template v-if="source && trust">
        <label>{{ t('intelligence.newLevel') }}<select v-model="level" required>
          <option v-for="l in ['A', 'B', 'C'].filter(l => l !== source!.trust)" :key="l" :value="l">{{ t('intelligence.level4', { l }) }}</option>
        </select></label>
        <label>{{ t('intelligence.reasonAndEvidence') }}<textarea v-model.trim="reason" rows="3" maxlength="300" required></textarea></label>
        <small>{{ t('intelligence.takesEffectOnceASecurity') }}</small>
      </template>
      <template v-else>
        <template v-if="!source">
          <label>{{ t('intelligence.sourceName') }}<input v-model.trim="name" maxlength="160" required /></label>
          <label>{{ t('intelligence.dataFormat') }}<select v-model="kind"><option v-for="(text, value) in sourceKinds" :key="value" :value="value">{{ text }}</option></select></label>
          <label>{{ t('intelligence.url') }}<input v-model.trim="url" type="url" pattern="https://.*" placeholder="https://" spellcheck="false" required /></label>
          <label>{{ t('intelligence.approvedRedirectSitesOptional') }}<input v-model.trim="hosts" spellcheck="false" :placeholder="t('intelligence.hostNamesSeparatedByCommas')" /></label>
          <small>{{ t('intelligence.newSourcesAlwaysStartAt') }}</small>
        </template>
        <label>{{ t('intelligence.checkIntervalMinutes') }}<input v-model.number="minutes" type="number" min="5" max="10080" required /></label>
        <label v-if="source"><input v-model="enabled" type="checkbox" /> {{ t('intelligence.enableSchedule') }}</label>
      </template>
      <div class="row"><button class="primary" :disabled="busy">{{ source && trust ? t('intelligence.submitRequest') : t('intelligence.saveSource') }}</button>
        <button type="button" class="quiet" @click="emit('close')">{{ t('common.cancel') }}</button></div>
    </form>
  </section>
</template>
