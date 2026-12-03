<script setup lang="ts">
import { Link, usePage } from '@inertiajs/vue3';

/** The 11 Settings tabs (docs/16 §6.2, M-CFG-*). Paths live only here: change a URL in this list. */
const SETTINGS_TABS = [
    { label: 'General', href: '/settings/general' },
    { label: 'Zones & SOA', href: '/settings/zone-defaults' },
    { label: 'DNSSEC', href: '/settings/dnssec-policy' },
    { label: 'Encrypted transport', href: '/security/certificates' },
    { label: 'Resolution & cache', href: '/settings/node-config/recursion' },
    { label: 'Security', href: '/settings/dns-security' },
    { label: 'Transfers', href: '/settings/zone-transfers' },
    { label: 'Logs & retention', href: '/settings/log-retention' },
    { label: 'Integrations', href: '/settings/sso' },
    { label: 'Notifications', href: '/settings/notifications' },
    { label: 'Backup', href: '/settings/backup-restore' },
] as const;

/** `current` overrides the URL match, for pages reached under another path (e.g. `/settings/security` → General). */
const props = defineProps<{ current?: string }>();
const page = usePage();
const path = () => props.current ?? page.url.split(/[?#]/)[0];
const active = (href: string) => path() === href || path().startsWith(`${href}/`);
</script>

<template>
  <nav class="tabs tabs-bordered mb-4 overflow-x-auto whitespace-nowrap" role="tablist" :aria-label="$t('Settings')">
    <Link
      v-for="tab in SETTINGS_TABS"
      :key="tab.href"
      :href="tab.href"
      role="tab"
      class="tab shrink-0"
      :class="{ 'tab-active border-primary': active(tab.href) }"
      :aria-selected="active(tab.href)"
      :aria-current="active(tab.href) ? 'page' : undefined"
    >
      {{ $t(tab.label) }}
    </Link>
  </nav>
</template>
