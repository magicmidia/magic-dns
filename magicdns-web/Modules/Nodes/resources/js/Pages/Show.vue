<script setup lang="ts">
// Placeholder (workstream C, docs/16 §7): real props of the server detail (M-SRV); workstream D replaces this component.
import { Head } from '@inertiajs/vue3';
import AppLayout from '@/Layouts/AppLayout.vue';

const props = defineProps<Record<string, unknown>>();
</script>

<template>
  <Head :title="$t('Server')" />
  <AppLayout :title="$t('Server')">
    <pre class="overflow-auto font-mono text-xs">{{ props }}</pre>
  </AppLayout>
</template>
