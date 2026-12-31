<script setup lang="ts">
import { onMounted, reactive, shallowRef } from 'vue'
import { useSession, type Page } from './session'
import { useTask } from './useTask'
import { confirmAction } from './confirm'
import { time } from './labels'
import type { Signer } from './bundle'

const session = useSession()
const { run, busy, error } = useTask()
const signers = shallowRef<Signer[]>([])
const form = reactive({ name: '', publicKey: '' })

async function load() {
  signers.value = (await session.api<Page<Signer>>('intelligence/signers?limit=100')).items
}
onMounted(() => run(load))
function add() {
  run(async () => {
    await session.api('intelligence/signers', 'POST', form)
    Object.assign(form, { name: '', publicKey: '' })
    await load()
  })
}
async function revoke(s: Signer) {
  if (!(await confirmAction({ title: '停止信任簽署者', message: '確定停止信任「' + s.name + '」？之後由它簽署的資料包都會拒收，已匯入的資料不受影響。', confirmText: '停止信任' }))) return
  run(async () => {
    await session.api('intelligence/signers/' + s.id, 'DELETE')
    await load()
  })
}
</script>

<template>
  <section class="ds-panel" aria-labelledby="signers">
    <h2 id="signers">受信任的簽署者</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-if="!busy && !signers.length">尚未登錄簽署者，所有資料包都會拒收。</p>
    <div v-for="s in signers" :key="s.id" class="record row spread">
      <div><strong>{{ s.name }}</strong> <span v-if="s.revokedAt" class="ds-status">已撤銷</span>
        <div class="muted">SHA-256 指紋 <code>{{ s.fingerprint }}</code></div>
        <small>{{ time(s.addedAt) }} 由 {{ s.addedBy }} 登錄<template v-if="s.revokedAt">，{{ time(s.revokedAt) }} 撤銷</template></small></div>
      <button v-if="session.security && !s.revokedAt" type="button" class="quiet" :disabled="busy" @click="revoke(s)">撤銷</button>
    </div>
    <form v-if="session.security" aria-label="登錄簽署者" @submit.prevent="add">
      <label>名稱<input v-model.trim="form.name" maxlength="160" required placeholder="例如：情資主機 2027" /></label>
      <label>公鑰（PEM）<textarea v-model.trim="form.publicKey" rows="4" required maxlength="1000" placeholder="-----BEGIN PUBLIC KEY-----" autocomplete="off" spellcheck="false"></textarea></label>
      <small>登錄後，請以電話等其他管道，與連網主機的管理者核對指紋。私鑰只留在連網主機。</small>
      <div><button :disabled="busy">登錄簽署者</button></div>
    </form>
    <small v-else>由資安管理者登錄或撤銷。</small>
  </section>
</template>
