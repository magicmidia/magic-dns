<script setup lang="ts">
import { Link } from '@inertiajs/vue3';

/** Tabs of Tela 5 (docs/04), plus "DNS interno" (docs/16 §6.2, M-INT). */
defineProps<{ current: string }>();

const tabs = [
    { key: 'blocklists', href: '/filtering/blocklists', label: 'Blocklists' },
    { key: 'policies', href: '/filtering/policies', label: 'Policies & Clients' },
    { key: 'rules', href: '/filtering/rules', label: 'Custom Rules & Simulator' },
    { key: 'internal-dns', href: '/filtering/internal-dns', label: 'Internal DNS' },
] as const;
</script>

<template>
  <nav class="tabs tabs-bordered overflow-x-auto whitespace-nowrap" role="tablist" :aria-label="$t('Filtering')">
    <Link
      v-for="t in tabs"
      :key="t.key"
      :href="t.href"
      role="tab"
      class="tab shrink-0"
      :class="{ 'tab-active border-primary': t.key === current }"
      :aria-selected="t.key === current"
      :aria-current="t.key === current ? 'page' : undefined"
      preserve-scroll
    >
      {{ $t(t.label) }}
    </Link>
  </nav>
</template>
