<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { usePaged } from './usePaged'
import { time } from './labels'
import { backupStates, type BackupRun, type HeldDelivery, type Recovery } from './recovery'
import HeldDeliveryItem from './HeldDeliveryItem.vue'
import SkeletonBlock from './SkeletonBlock.vue'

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
  <header class="ds-head"><h1 class="ds-title">備份與復原</h1></header>
  <p v-if="error || backups.error.value || held.error.value" role="alert">{{ error || backups.error.value || held.error.value }}</p>
  <section v-else-if="!status" class="ds-panel"><SkeletonBlock :rows="5" /></section>
  <section v-if="status" class="ds-panel" aria-labelledby="backup">
    <h2 id="backup">資料庫備份</h2>
    <p v-if="status.overdue" role="alert">超過 26 小時沒有成功的備份。請查看 <code>backup</code> 服務的日誌與備份目錄的可用空間。</p>
    <p v-if="status.backup">最近一次成功備份的資料時間為 {{ time(status.backup.startedAt) }}，檔案 {{ status.backup.file }}（{{ size(status.backup.size) }}）。</p>
    <small>備份不含主金鑰。請在密鑰管理工具另行保管，遺失後無法解開整合憑證與登入驗證設定。</small>
    <div v-if="backups.items.value.length" class="scroll" tabindex="0" role="region" aria-label="備份紀錄"><table>
      <thead><tr><th scope="col">開始時間</th><th scope="col">結果</th><th scope="col">檔案</th><th scope="col">大小</th></tr></thead>
      <tbody><tr v-for="b in backups.items.value" :key="b.id"><td>{{ time(b.startedAt) }}</td>
        <td><span class="ds-status" :data-tone="b.state === 'failed' ? 'danger' : undefined">{{ backupStates[b.state] }}</span></td><td>{{ b.file }}</td><td>{{ size(b.size) }}</td></tr></tbody>
    </table></div>
    <button v-if="backups.page.value?.nextCursor" type="button" class="quiet" :disabled="backups.busy.value" @click="backups.more">載入更多</button>
  </section>
  <section v-if="status?.recovery" class="ds-panel" aria-labelledby="recovery">
    <h2 id="recovery">最近一次還原</h2>
    <dl class="grid">
      <div><dt>資料時間</dt><dd>{{ time(status.recovery.dataAt) }}</dd></div>
      <div><dt>原系統中斷時間</dt><dd>{{ status.recovery.stoppedAt ? time(status.recovery.stoppedAt) : '未提供' }}</dd></div>
      <div><dt>還原時間</dt><dd>{{ time(status.recovery.startedAt) }}</dd></div>
      <div><dt>通知核對</dt><dd>自動補送 {{ status.recovery.resumed }}、已失效略過 {{ status.recovery.outdated }}、待確認 {{ status.held }}</dd></div>
    </dl>
  </section>
  <section v-if="status?.recovery" class="ds-panel" aria-labelledby="held">
    <div class="ds-panel-head"><h2 id="held">還原後待確認的通知</h2>
      <label class="check ds-check"><input v-model="decided" type="checkbox" @change="refresh"> 只看已核對</label></div>
    <p class="muted">備份之後，原系統可能已送出這些通知。請向收件人或郵件伺服器紀錄確認，再決定補送或略過。</p>
    <p v-if="held.page.value && !held.items.value.length" role="status">{{ decided ? '尚無核對紀錄。' : '沒有待確認的通知。' }}</p>
    <HeldDeliveryItem v-for="d in held.items.value" :key="d.id + '-' + d.version" :item="d" @decided="refresh" />
    <button v-if="held.page.value?.nextCursor" type="button" class="quiet" :disabled="held.busy.value" @click="held.more">載入更多</button>
  </section>
</template>
