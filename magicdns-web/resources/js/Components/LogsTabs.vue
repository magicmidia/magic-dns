<script setup lang="ts">
import { Link } from '@inertiajs/vue3';
import { computed } from 'vue';
import { useAuth } from '@/composables/useAuth';

/** Query Logs area tabs (docs/16 §6.2, M-ACESSOS): DNS queries / Audit / Panel access, each behind its permission. */
const props = defineProps<{ current: '/logs' | '/audit' | '/access-log' }>();
const { can } = useAuth();
const tabs = computed(() =>
    [
        { label: 'DNS queries', href: '/logs', show: can('telemetry.view') },
        { label: 'Audit', href: '/audit', show: can('audit.view') },
        { label: 'Panel access', href: '/access-log', show: can('audit.view') },
    ].filter((tab) => tab.show),
);
</script>

<template>
  <nav v-if="tabs.length > 1" class="tabs tabs-bordered mb-4 overflow-x-auto whitespace-nowrap" role="tablist" :aria-label="$t('Access log')">
    <Link
      v-for="tab in tabs"
      :key="tab.href"
      :href="tab.href"
      role="tab"
      class="tab shrink-0"
      :class="{ 'tab-active border-primary': props.current === tab.href }"
      :aria-selected="props.current === tab.href"
    >
      {{ $t(tab.label) }}
    </Link>
  </nav>
</template>
