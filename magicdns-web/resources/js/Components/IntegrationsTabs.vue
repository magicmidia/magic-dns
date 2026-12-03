<script setup lang="ts">
import { Link } from '@inertiajs/vue3';

/** "Integrations & APIs" tabs (docs/16 §6.2, M-INTEG); the whole area needs settings.manage (checked by the routes). */
const props = defineProps<{ current: '/integrations' | '/integrations/apis' | '/integrations/api-keys' | '/integrations/webhooks' }>();
const tabs = [
    { label: 'Integrations', href: '/integrations' },
    { label: 'Query APIs', href: '/integrations/apis' },
    { label: 'API keys', href: '/integrations/api-keys' },
    { label: 'Webhooks', href: '/integrations/webhooks' },
];
</script>

<template>
  <nav class="tabs tabs-bordered mb-4 overflow-x-auto whitespace-nowrap" role="tablist" :aria-label="$t('Integrations & APIs')">
    <Link
      v-for="tab in tabs"
      :key="tab.href"
      :href="tab.href"
      role="tab"
      class="tab shrink-0"
      :class="{ 'tab-active border-primary': props.current === tab.href }"
      :aria-selected="props.current === tab.href"
      :aria-current="props.current === tab.href ? 'page' : undefined"
    >
      {{ $t(tab.label) }}
    </Link>
  </nav>
</template>
