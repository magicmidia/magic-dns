<script setup lang="ts">
// Placeholder (workstream C, docs/16 §7): real props of Settings › DNSSEC (M-CFG-DNSSEC, C35); workstream D replaces this component.
import { Head } from '@inertiajs/vue3';
import AppLayout from '@/Layouts/AppLayout.vue';

const props = defineProps<Record<string, unknown>>();
</script>

<template>
  <Head :title="$t('DNSSEC')" />
  <AppLayout :title="$t('DNSSEC')">
    <pre class="overflow-auto font-mono text-xs">{{ props }}</pre>
  </AppLayout>
</template>
