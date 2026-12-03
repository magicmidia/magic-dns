<script setup lang="ts">
// Placeholder (workstream C, docs/16 §7): real props of Settings › Segurança DNS (M-CFG-SEG, C37); workstream D replaces this component.
import { Head } from '@inertiajs/vue3';
import AppLayout from '@/Layouts/AppLayout.vue';

const props = defineProps<Record<string, unknown>>();
</script>

<template>
  <Head :title="$t('DNS security')" />
  <AppLayout :title="$t('DNS security')">
    <pre class="overflow-auto font-mono text-xs">{{ props }}</pre>
  </AppLayout>
</template>
