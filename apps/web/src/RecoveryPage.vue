<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { usePaged } from './usePaged'
import { time } from './labels'
import { backupStates, type BackupRun, type HeldDelivery, type Recovery } from './recovery'
import HeldDeliveryItem from './HeldDeliveryItem.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import RichText from './RichText'
import { t } from './i18n'

const session = useSession()
const { run, error } = useTask()
const status = shallowRef<Recovery>()
const backups = usePaged<BackupRun>('recovery/backups', 10)
const held = usePaged<HeldDelivery>('recovery/deliveries')
const decided = shallowRef(false)
function refresh() {
  return run(async () => {
    status.value = await session.api('recovery')
    await Promise.all([backups.load(), held.load({ state: decided.value ? 'decided' : '' })])
  })
}
onMounted(refresh)
const size = (bytes: number | null) => bytes === null ? '' : bytes < 1048576 ? Math.ceil(bytes / 1024) + ' KiB' : (bytes / 1048576).toFixed(1) + ' MiB'
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('administration.backupAndRecovery') }}</h1></header>
  <p v-if="error || backups.error.value || held.error.value" role="alert">{{ error || backups.error.value || held.error.value }}</p>
  <section v-else-if="!status" class="ds-panel"><SkeletonBlock :rows="5" /></section>
  <section v-if="status" class="ds-panel" aria-labelledby="backup">
    <h2 id="backup">{{ t('administration.databaseBackups') }}</h2>
    <p v-if="status.overdue" role="alert"><RichText :text="t('administration.noBackupHasSucceededFor')"><template #service><code>backup</code></template></RichText></p>
    <p v-if="status.backup">{{ t('administration.theLastSuccessfulBackupHas', { startedAt: time(status.backup.startedAt), file: status.backup.file, size: size(status.backup.size) }) }}</p>
    <small>{{ t('administration.backupsDoNotContainThe') }}</small>
    <div v-if="backups.items.value.length" class="scroll" tabindex="0" role="region" :aria-label="t('administration.backupHistory')"><table>
      <thead><tr><th scope="col">{{ t('administration.startedAt') }}</th><th scope="col">{{ t('administration.result') }}</th><th scope="col">{{ t('administration.file') }}</th><th scope="col">{{ t('administration.size') }}</th></tr></thead>
      <tbody><tr v-for="b in backups.items.value" :key="b.id"><td>{{ time(b.startedAt) }}</td>
        <td><span class="ds-status" :data-tone="b.state === 'failed' ? 'danger' : undefined">{{ backupStates[b.state] }}</span></td><td>{{ b.file }}</td><td>{{ size(b.size) }}</td></tr></tbody>
    </table></div>
    <button v-if="backups.page.value?.nextCursor" type="button" class="quiet" :disabled="backups.busy.value" @click="backups.more">{{ t('common.loadMore') }}</button>
  </section>
  <section v-if="status?.recovery" class="ds-panel" aria-labelledby="recovery">
    <h2 id="recovery">{{ t('administration.lastRestore') }}</h2>
    <dl class="grid">
      <div><dt>{{ t('administration.dataFrom') }}</dt><dd>{{ time(status.recovery.dataAt) }}</dd></div>
      <div><dt>{{ t('administration.originalSystemStoppedAt') }}</dt><dd>{{ status.recovery.stoppedAt ? time(status.recovery.stoppedAt) : t('administration.notProvided') }}</dd></div>
      <div><dt>{{ t('administration.restoredAt') }}</dt><dd>{{ time(status.recovery.startedAt) }}</dd></div>
      <div><dt>{{ t('administration.notificationReview') }}</dt><dd>{{ t('administration.resentAutomaticallySkippedAsNo', { resumed: status.recovery.resumed, outdated: status.recovery.outdated, held: status.held }) }}</dd></div>
    </dl>
  </section>
  <section v-if="status?.recovery" class="ds-panel" aria-labelledby="held">
    <div class="ds-panel-head"><h2 id="held">{{ t('administration.notificationsHeldAfterTheRestore') }}</h2>
      <label class="check ds-check"><input v-model="decided" type="checkbox" @change="refresh"> {{ t('administration.onlyReviewed') }}</label></div>
    <p class="muted">{{ t('administration.theOriginalSystemMayHave') }}</p>
    <p v-if="held.page.value && !held.items.value.length" role="status">{{ decided ? t('administration.nothingReviewedYet') : t('administration.noHeldNotifications') }}</p>
    <HeldDeliveryItem v-for="d in held.items.value" :key="d.id + '-' + d.version" :item="d" @decided="refresh" />
    <button v-if="held.page.value?.nextCursor" type="button" class="quiet" :disabled="held.busy.value" @click="held.more">{{ t('common.loadMore') }}</button>
  </section>
</template>
