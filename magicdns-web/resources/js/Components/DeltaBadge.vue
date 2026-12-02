<script setup lang="ts">
import { computed } from 'vue';
import { deltaTone, type DeltaSense } from '@/composables/liveMetrics';

/** 24 h variation of a KPI (D5): `better` says which direction is good for this KPI. */
const props = defineProps<{ value: number | null | undefined; better: DeltaSense }>();
const delta = computed(() => deltaTone(props.value, props.better));
const toneClass = { good: 'text-success', bad: 'text-error', neutral: 'text-base-content/60' };
</script>

<template>
  <span
    class="font-mono text-xs font-medium normal-case tracking-normal"
    :class="toneClass[delta.tone]"
    :title="$t('Change vs. 24 h ago')"
  >
    <span class="sr-only">{{ $t('Change vs. 24 h ago') }}:</span>
    {{ delta.text }}
  </span>
</template>
