<script setup lang="ts">
import { computed } from 'vue';
import { deltaTone, type DeltaSense } from '@/composables/liveMetrics';

/** Variation of a KPI (D5): `better` says which direction is good; `label` names the baseline (default: 24 h ago). */
const props = withDefaults(defineProps<{ value: number | null | undefined; better: DeltaSense; label?: string }>(), { label: 'Change vs. 24 h ago' });
const delta = computed(() => deltaTone(props.value, props.better));
const toneClass = { good: 'text-success', bad: 'text-error', neutral: 'text-base-content/60' };
</script>

<template>
  <span
    class="font-mono text-xs font-medium normal-case tracking-normal"
    :class="toneClass[delta.tone]"
    :title="$t(label)"
  >
    <span class="sr-only">{{ $t(label) }}:</span>
    {{ delta.text }}
  </span>
</template>
