<script setup lang="ts">
import { Link } from '@inertiajs/vue3';

defineProps<{ current: 'incidents' | 'alerting'; alerting: boolean }>();
</script>

<template>
  <nav class="tabs tabs-bordered mb-4" role="tablist" :aria-label="$t('Incident Center')">
    <Link href="/incidents" role="tab" class="tab" :class="{ 'tab-active border-primary': current === 'incidents' }" :aria-selected="current === 'incidents'">
      {{ $t('Incidents') }}
    </Link>
    <Link v-if="alerting" href="/alerting" role="tab" class="tab" :class="{ 'tab-active border-primary': current === 'alerting' }" :aria-selected="current === 'alerting'">
      {{ $t('Alerting') }}
    </Link>
  </nav>
</template>
