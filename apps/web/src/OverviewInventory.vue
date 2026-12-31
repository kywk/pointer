<script setup lang="ts">
import { day } from './labels'
import { categories } from './inventory'
import type { Overview } from './reading'

const { inventory } = defineProps<{ inventory: Overview['inventory'] }>()
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>軟體清冊完整度</h2><RouterLink to="/services">所有服務</RouterLink></div>
    <p>{{ inventory.services }} 個服務，{{ inventory.missing }} 個尚無清冊，{{ inventory.incomplete }} 個清冊有缺漏。</p>
    <article v-for="i in inventory.items" :key="i.service.id" class="record">
      <RouterLink :to="i.sbomId ? '/sboms/' + i.sbomId : '/services/' + i.service.id + '/sboms'"><strong>{{ i.service.name }}</strong></RouterLink>
      <div class="row tags"><span v-if="!i.sbomId" class="ds-status" data-tone="danger">尚無清冊</span>
        <template v-else><span>建置 {{ i.build }} · 版本 {{ i.version }}</span><span>更新 {{ day(i.updatedAt) }}</span>
          <span v-if="i.gaps.length">缺漏 {{ i.gaps.map(g => categories[g]).join('、') }}</span><span v-else class="ds-status">完整</span></template></div>
    </article>
  </section>
</template>
