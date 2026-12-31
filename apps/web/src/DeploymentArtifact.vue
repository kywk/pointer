<script setup lang="ts">
import type { DeploymentMember } from './deployment'
import { t } from './i18n'
import { time } from './labels'

defineProps<{ member: DeploymentMember }>()
</script>

<template>
  <div class="row tags">
    <span>{{ t('assets.artifact') }} <code class="mono">{{ member.artifactType }} {{ member.artifactDigest ?? member.imageDigest ?? t('assets.unknown') }}</code></span>
    <span>{{ t('assets.deployedAt', { at: member.deployedAt ? time(member.deployedAt) : t('assets.unknown') }) }}</span>
  </div>
</template>

<style scoped>
code { overflow-wrap: anywhere; }
</style>
