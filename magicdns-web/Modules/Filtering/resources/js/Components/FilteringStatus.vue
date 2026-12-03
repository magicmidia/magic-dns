<script setup lang="ts">
import { Link, useForm } from '@inertiajs/vue3';
import { AlertTriangle, Settings2 } from 'lucide-vue-next';
import { computed, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import { blockModeLabels } from '../filteringTypes';

/** `settings` prop of Filtering::Index (FilteringSettingsController::settings). */
export interface FilteringSettings {
    default_block_mode: string;
    default_block_ipv4: string | null;
    default_block_ipv6: string | null;
}

/** `nodeFilterStatus` row (NodeFilterStatus::forUser, C13): warnings = rules the node/engine could not apply. */
export interface NodeFilterStatusRow {
    node_id: string;
    node: string;
    driver: string;
    revision: number | null;
    warnings: string[];
    /** Last external driver sync (null for magic-dnsd). */
    sync: { revision: number | null; synced_at: string; ok: boolean; message: string | null; warnings: string[] } | null;
}

/**
 * D16: default block mode (policies without their own mode, C13c) and the band of rules the nodes ignored or failed
 * to sync. The band disappears as soon as no node reports anything.
 */
const props = defineProps<{ settings: FilteringSettings | null; nodes: NodeFilterStatusRow[]; blockModes: string[]; canManage: boolean }>();

const editing = ref(false);
const form = useForm({
    default_block_mode: props.settings?.default_block_mode ?? 'zero_ip',
    default_block_ipv4: props.settings?.default_block_ipv4 ?? '',
    default_block_ipv6: props.settings?.default_block_ipv6 ?? '',
});
const save = () =>
    form
        .transform((d) => ({ ...d, default_block_ipv4: d.default_block_ipv4 || null, default_block_ipv6: d.default_block_ipv6 || null }))
        .put('/filtering/settings', {
            preserveScroll: true,
            onSuccess: () => {
                form.defaults();
                editing.value = false;
            },
        });
const failedSync = (n: NodeFilterStatusRow) => (n.sync && !n.sync.ok ? n.sync.message : null);
const affected = computed(() => props.nodes.filter((n) => n.warnings.length || failedSync(n)));
const ignoredCount = computed(() => affected.value.reduce((sum, n) => sum + n.warnings.length, 0));
const failedCount = computed(() => affected.value.filter(failedSync).length);
</script>

<template>
  <div class="mb-4 space-y-3">
    <details v-if="affected.length" class="alert alert-soft alert-warning block text-sm">
      <summary class="flex cursor-pointer list-none items-center gap-2">
        <AlertTriangle class="size-4 shrink-0" :stroke-width="1.5" />
        <span>
          <template v-if="ignoredCount">{{ $t(':rules rules ignored on :nodes nodes', { rules: String(ignoredCount), nodes: String(affected.length) }) }}</template>
          <template v-if="ignoredCount && failedCount"> · </template>
          <template v-if="failedCount">{{ $t(':count nodes failed the last filter sync', { count: String(failedCount) }) }}</template>
        </span>
        <span class="ml-auto text-xs underline">{{ $t('Details') }}</span>
      </summary>
      <ul class="mt-2 space-y-2">
        <li v-for="node in affected" :key="node.node_id">
          <Link :href="`/topology?node=${node.node_id}`" class="link font-mono text-xs">{{ node.node }}</Link>
          <span class="text-base-content/60 text-xs"> · {{ $t(`driver.${node.driver}`) }}</span>
          <span v-if="node.revision !== null" class="text-base-content/60 font-mono text-xs"> · rev {{ node.revision }}</span>
          <ul class="list-disc ps-5 text-xs">
            <li v-if="failedSync(node)" class="text-error">{{ failedSync(node) }}</li>
            <li v-for="(w, i) in node.warnings" :key="i">{{ w }}</li>
          </ul>
        </li>
      </ul>
    </details>

    <section v-if="settings" class="card border-base-300 border px-4 py-3" :aria-label="$t('Default block mode')">
      <div v-if="!editing" class="flex flex-wrap items-center gap-2 text-sm">
        <Settings2 class="text-base-content/60 size-4" :stroke-width="1.5" />
        <span class="text-base-content/70">{{ $t('Default block mode') }}:</span>
        <span class="font-medium">{{ $t(blockModeLabels[settings.default_block_mode] ?? settings.default_block_mode) }}</span>
        <span v-if="settings.default_block_mode === 'custom_ip'" class="text-base-content/70 font-mono text-xs">
          {{ [settings.default_block_ipv4, settings.default_block_ipv6].filter(Boolean).join(' · ') }}
        </span>
        <button v-if="canManage" type="button" class="btn btn-text btn-xs ml-auto" @click="editing = true">{{ $t('Change') }}</button>
      </div>
      <form v-else class="grid items-end gap-3 sm:grid-cols-[14rem_1fr_1fr_auto]" @submit.prevent="save">
        <FormField id="filter-default-mode" :label="$t('Default block mode')" :error="form.errors.default_block_mode">
          <select id="filter-default-mode" v-model="form.default_block_mode" class="select select-sm w-full">
            <option v-for="mode in blockModes" :key="mode" :value="mode">{{ $t(blockModeLabels[mode] ?? mode) }}</option>
          </select>
        </FormField>
        <template v-if="form.default_block_mode === 'custom_ip'">
          <FormField id="filter-default-ip4" :label="$t('Custom IPv4')" :error="form.errors.default_block_ipv4">
            <input id="filter-default-ip4" v-model="form.default_block_ipv4" class="input input-sm w-full font-mono" required placeholder="10.0.0.1" />
          </FormField>
          <FormField id="filter-default-ip6" :label="$t('Custom IPv6')" :error="form.errors.default_block_ipv6">
            <input id="filter-default-ip6" v-model="form.default_block_ipv6" class="input input-sm w-full font-mono" placeholder="2001:db8::1" />
          </FormField>
        </template>
        <div class="flex gap-2 sm:col-start-4">
          <button type="button" class="btn btn-text btn-sm" @click="form.reset(); form.clearErrors(); editing = false">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </section>
  </div>
</template>
