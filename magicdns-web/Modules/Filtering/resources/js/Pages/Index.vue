<script setup lang="ts">
import { Head, Link } from '@inertiajs/vue3';
import { computed } from 'vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import BlocklistsTab from '../Components/BlocklistsTab.vue';
import FilteringStatus, { type FilteringSettings, type IgnoredRules } from '../Components/FilteringStatus.vue';
import PoliciesTab from '../Components/PoliciesTab.vue';
import RulesTab from '../Components/RulesTab.vue';
import type { BlocklistRow, CatalogEntry, PolicyRow, RuleRow } from '../filteringTypes';

const props = defineProps<{
    tab: 'blocklists' | 'policies' | 'rules';
    blocklists: BlocklistRow[];
    policies: PolicyRow[];
    rules: RuleRow[];
    catalog: CatalogEntry[];
    services: { key: string; name: string }[];
    timezones: string[];
    formats: string[];
    blockModes: string[];
    logModes: string[];
    bundle: { revision: number; created_at: string | null } | null;
    can: { manage: boolean };
    /** C13: default block mode and rules the nodes ignored (absent until the backend sends them). */
    settings?: FilteringSettings | null;
    ignoredRules?: IgnoredRules[];
}>();

const tabs = [
    { key: 'blocklists', label: 'Blocklists' },
    { key: 'policies', label: 'Policies & Clients' },
    { key: 'rules', label: 'Custom Rules & Simulator' },
] as const;
const current = computed(() => tabs.find((t) => t.key === props.tab) ?? tabs[0]);
</script>

<template>
  <Head :title="$t(current.label)" />
  <AppLayout :title="$t('Filtering')">
    <div class="mb-4 flex flex-wrap items-end gap-3">
      <nav class="tabs tabs-bordered" role="tablist" :aria-label="$t('Filtering')">
        <Link
          v-for="t in tabs"
          :key="t.key"
          :href="`/filtering/${t.key}`"
          role="tab"
          class="tab"
          :class="{ 'tab-active border-primary': t.key === tab }"
          :aria-selected="t.key === tab"
          preserve-scroll
        >
          {{ $t(t.label) }}
        </Link>
      </nav>
      <p class="text-base-content/60 ml-auto whitespace-nowrap text-xs">
        {{ $t('Bundle revision') }} <span class="font-mono">{{ bundle?.revision ?? '—' }}</span>
      </p>
    </div>

    <FilteringStatus :settings="settings ?? null" :ignored="ignoredRules ?? []" :block-modes="blockModes" :can-manage="can.manage" />

    <BlocklistsTab v-if="tab === 'blocklists'" :blocklists="blocklists" :catalog="catalog" :formats="formats" :can-manage="can.manage" />
    <PoliciesTab
      v-else-if="tab === 'policies'"
      :policies="policies"
      :blocklists="blocklists"
      :services="services"
      :timezones="timezones"
      :block-modes="blockModes"
      :log-modes="logModes"
      :can-manage="can.manage"
    />
    <RulesTab v-else :rules="rules" :policies="policies" :can-manage="can.manage" />
  </AppLayout>
</template>
