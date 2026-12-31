<script setup lang="ts">
import { onMounted, reactive, shallowRef } from 'vue'
import { useSession, type Page } from './session'
import { useTask } from './useTask'
import { confirmAction } from './confirm'
import { time } from './labels'
import type { Signer } from './bundle'
import { t } from './i18n'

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
  if (!(await confirmAction({ title: t('intelligence.stopTrustingSigner'), message: t('intelligence.stopTrustingBundlesItSigns', { name: s.name }), confirmText: t('intelligence.stopTrusting') }))) return
  run(async () => {
    await session.api('intelligence/signers/' + s.id, 'DELETE')
    await load()
  })
}
</script>

<template>
  <section class="ds-panel" aria-labelledby="signers">
    <h2 id="signers">{{ t('intelligence.trustedSigners') }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-if="!busy && !signers.length">{{ t('intelligence.noSignersRegisteredSoAll') }}</p>
    <div v-for="s in signers" :key="s.id" class="record row spread">
      <div><strong>{{ s.name }}</strong> <span v-if="s.revokedAt" class="ds-status">{{ t('common.revoked') }}</span>
        <div class="muted">{{ t('intelligence.sha256Fingerprint') }} <code>{{ s.fingerprint }}</code></div>
        <small>{{ t('intelligence.registeredBy', { addedAt: time(s.addedAt), addedBy: s.addedBy }) }}<template v-if="s.revokedAt">{{ t('intelligence.revoked', { revokedAt: time(s.revokedAt) }) }}</template></small></div>
      <button v-if="session.security && !s.revokedAt" type="button" class="quiet" :disabled="busy" @click="revoke(s)">{{ t('common.revoke') }}</button>
    </div>
    <form v-if="session.security" :aria-label="t('intelligence.registerSigner')" @submit.prevent="add">
      <label>{{ t('common.name') }}<input v-model.trim="form.name" maxlength="160" required :placeholder="t('intelligence.forExampleIntelHost2027')" /></label>
      <label>{{ t('intelligence.publicKeyPem') }}<textarea v-model.trim="form.publicKey" rows="4" required maxlength="1000" placeholder="-----BEGIN PUBLIC KEY-----" autocomplete="off" spellcheck="false"></textarea></label>
      <small>{{ t('intelligence.afterRegisteringCheckTheFingerprint') }}</small>
      <div><button :disabled="busy">{{ t('intelligence.registerSigner') }}</button></div>
    </form>
    <small v-else>{{ t('intelligence.securityAdministratorsRegisterAndRevoke') }}</small>
  </section>
</template>
