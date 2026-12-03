<script setup lang="ts">
import { Link } from '@inertiajs/vue3';

/** Tabs of Topology & Replication (docs/16 §6.2): the topology graph and the transfers list (M-REPL). */
defineProps<{ current: 'topology' | 'replications' }>();

const tabs = [
    { key: 'topology', href: '/topology', label: 'Topology' },
    { key: 'replications', href: '/replications', label: 'Transfers' },
] as const;
</script>

<template>
  <nav class="tabs tabs-bordered mb-4" role="tablist" :aria-label="$t('Topology & Replication')">
    <Link
      v-for="t in tabs"
      :key="t.key"
      :href="t.href"
      role="tab"
      class="tab"
      :class="{ 'tab-active border-primary': t.key === current }"
      :aria-selected="t.key === current"
      :aria-current="t.key === current ? 'page' : undefined"
    >
      {{ $t(t.label) }}
    </Link>
  </nav>
</template>
