<script setup lang="ts">
// Placeholder (workstream C, docs/16 §7): real props of Integrations & APIs › Query APIs (M-INTEG); workstream D replaces this component.
import { Head } from '@inertiajs/vue3';
import AppLayout from '@/Layouts/AppLayout.vue';

const props = defineProps<Record<string, unknown>>();
</script>

<template>
  <Head :title="$t('Query APIs')" />
  <AppLayout :title="$t('Query APIs')">
    <pre class="overflow-auto font-mono text-xs">{{ props }}</pre>
  </AppLayout>
</template>
