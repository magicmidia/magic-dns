<script setup lang="ts">
import { Check, Minus } from 'lucide-vue-next';
import { capabilityKeys, type Capabilities } from '../driverTypes';

defineProps<{ capabilities: Capabilities }>();
</script>

<template>
  <ul class="grid grid-cols-2 gap-x-4 gap-y-1.5 text-sm sm:grid-cols-3" :aria-label="$t('Capabilities')">
    <li v-for="key in capabilityKeys" :key="key" class="flex items-center gap-1.5" :class="capabilities[key] ? '' : 'text-base-content/45'">
      <span
        class="inline-flex size-4 shrink-0 items-center justify-center rounded"
        :class="capabilities[key] ? 'bg-success/15 text-success' : 'bg-base-200'"
      >
        <Check v-if="capabilities[key]" class="size-3" :stroke-width="2" />
        <Minus v-else class="size-3" :stroke-width="1.5" />
      </span>
      <span>{{ $t(`capability.${key}`) }}</span>
      <span class="sr-only">{{ capabilities[key] ? $t('supported') : $t('not supported') }}</span>
    </li>
  </ul>
</template>
