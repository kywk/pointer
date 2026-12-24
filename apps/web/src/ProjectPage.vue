<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { usePaged } from './usePaged'
import { useTask } from './useTask'
import type { Project, Service } from './exposure'
import RiskSummary from './RiskSummary.vue'
import ServiceLines from './ServiceLines.vue'
import ServiceTrail from './ServiceTrail.vue'

const id = Number(useRoute().params.id)
const session = useSession()
const { run, error } = useTask()
const project = shallowRef<Project>()
const { page, items, busy, error: listError, load, more } = usePaged<Service>('services')
onMounted(() => run(async () => {
  project.value = await session.api('projects/' + id)
  await load({ project: id })
}))
</script>

<template>
  <p v-if="error || listError" role="alert">{{ error || listError }}</p>
  <template v-if="project">
    <ServiceTrail :project="project" />
    <h1>{{ project.name }}</h1>
    <div class="row tags"><RiskSummary v-if="project.services" :alerts="project.alerts" :comparison="project.comparison" /><span>負責團隊 {{ project.team.name }}</span></div>
    <section>
      <div class="row spread"><h2>服務</h2><span v-if="page" class="muted">{{ page.total }} 個可查看的服務</span></div>
      <p v-if="page && !page.total">這個專案沒有你可查看的服務。</p>
      <ServiceLines :services="items" in-project />
      <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
    </section>
  </template>
</template>
