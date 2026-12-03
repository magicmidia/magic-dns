<script setup lang="ts">
import { Head, Link, router } from '@inertiajs/vue3';
import { watchDebounced } from '@vueuse/core';
import { ArrowRight, RefreshCw, Search, Settings2 } from 'lucide-vue-next';
import { ref } from 'vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import TopologyTabs from '../../../../Nodes/resources/js/Components/TopologyTabs.vue';

interface TransferRow {
    id: string;
    zone_id: string | null;
    zone_name: string;
    kind: string;
    node_id: string | null;
    node: string | null;
    peer: string | null;
    from_serial: number | null;
    to_serial: number | null;
    duration_ms: number | null;
    status: string;
    message: string | null;
    created_at: string;
}

interface ServerCard {
    id: string;
    name: string;
    role: string;
    driver_type: string;
    status: string;
    last_contact_at: string | null;
    zones: number;
    lagging: number;
    max_lag_ms: number;
    most_lagging: { zone: string; synced_serial: number; serial: number } | null;
}

const props = defineProps<{
    transfers: TransferRow[];
    filters: { kind: string; status: string; zone: string };
    kinds: string[];
    statuses: string[];
    servers: ServerCard[];
    /** TransferSettings (C7/C31) + global `transfer`/`hardening` node-config keys (null = not set globally). */
    policy: {
        catalog_enabled: boolean; catalog_zone_name: string; default_allow: string[]; default_tsig_key_id: string | null;
        notify: boolean | null; also_notify: string[] | null; weekly_full_axfr: boolean | null; require_tsig: boolean | null;
    };
    can: { sync: boolean };
}>();

const policySwitches = [
    { label: 'Automatic NOTIFY', value: props.policy.notify },
    { label: 'Require TSIG on transfers', value: props.policy.require_tsig },
    { label: 'Full AXFR once a week', value: props.policy.weekly_full_axfr },
];
const kind = ref(props.filters.kind);
const status = ref(props.filters.status);
const zone = ref(props.filters.zone);
const reload = () =>
    router.get(
        '/replications',
        { kind: kind.value || undefined, status: status.value || undefined, zone: zone.value || undefined },
        { preserveState: true, preserveScroll: true, replace: true },
    );
watchDebounced(zone, reload, { debounce: 300 });

const syncing = ref(false);
const syncNow = () => router.post('/replications/sync', {}, { preserveScroll: true, onStart: () => (syncing.value = true), onFinish: () => (syncing.value = false) });

const statusBadge: Record<string, string> = { ok: 'badge-success', running: 'badge-info', refused: 'badge-warning', failed: 'badge-error', noop: '' };
const nodeBadge: Record<string, string> = { online: 'badge-success', degraded: 'badge-warning', offline: 'badge-error', isolated: 'badge-error' };
const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString([], { dateStyle: 'short', timeStyle: 'medium' }) : '—');
const duration = (ms: number | null) => (ms === null ? '—' : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`);
const lag = (ms: number) => (ms <= 0 ? '—' : ms < 1000 ? `${ms} ms` : `${Math.round(ms / 1000)} s`);
const filtered = () => props.filters.kind || props.filters.status || props.filters.zone;
</script>

<template>
  <Head :title="$t('Transfers')" />
  <AppLayout :title="$t('Topology & Replication')">
    <TopologyTabs current="replications" />

    <div class="mb-4 flex flex-wrap items-center gap-2">
      <p class="text-base-content/60 text-sm">{{ $t('Zone transfers, NOTIFY and syncs reported by the servers.') }}</p>
      <button v-if="can.sync" class="btn btn-primary btn-sm ml-auto" :disabled="syncing" @click="syncNow">
        <RefreshCw class="size-4" :class="{ 'animate-spin': syncing }" :stroke-width="1.5" /> {{ $t('Sync now') }}
      </button>
    </div>

    <section :aria-label="$t('Servers')" class="mb-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <article v-for="s in servers" :key="s.id" class="card border-base-300 border">
        <div class="card-body gap-2 p-4">
          <div class="flex items-center gap-2">
            <Link :href="`/nodes/${s.id}`" class="link link-hover min-w-0 flex-1 truncate font-mono text-sm font-semibold">{{ s.name }}</Link>
            <span class="badge badge-soft badge-sm" :class="nodeBadge[s.status]">{{ $t(`node.${s.status}`) }}</span>
          </div>
          <p class="text-base-content/60 font-mono text-xs">{{ s.role }} · {{ s.driver_type }}</p>
          <dl class="grid grid-cols-2 gap-x-3 gap-y-1 text-xs">
            <dt class="text-base-content/60">{{ $t('Zones') }}</dt>
            <dd class="font-mono">{{ s.zones }}</dd>
            <dt class="text-base-content/60">{{ $t('Behind') }}</dt>
            <dd class="font-mono" :class="{ 'text-warning': s.lagging }">{{ s.lagging }}</dd>
            <dt class="text-base-content/60">{{ $t('Max lag') }}</dt>
            <dd class="font-mono">{{ lag(s.max_lag_ms) }}</dd>
            <dt class="text-base-content/60">{{ $t('Last contact') }}</dt>
            <dd>{{ when(s.last_contact_at) }}</dd>
          </dl>
          <p v-if="s.most_lagging" class="text-warning flex flex-wrap items-center gap-1 text-xs">
            <span class="font-mono">{{ s.most_lagging.zone }}</span>
            <span class="font-mono">{{ s.most_lagging.synced_serial }}</span>
            <ArrowRight class="size-3" :stroke-width="1.5" :aria-label="$t('to')" />
            <span class="font-mono">{{ s.most_lagging.serial }}</span>
          </p>
        </div>
      </article>
      <p v-if="!servers.length" class="text-base-content/60 col-span-full text-sm">{{ $t('No servers yet.') }}</p>
    </section>

    <div class="grid gap-4 lg:grid-cols-[1fr_18rem]">
      <div class="card border-base-300 overflow-hidden border">
        <div class="flex flex-wrap items-center gap-2 p-3">
          <label class="input input-sm flex max-w-xs flex-1 items-center gap-2">
            <Search class="size-4 shrink-0 opacity-60" :stroke-width="1.5" />
            <input v-model="zone" type="search" class="grow" :placeholder="$t('Filter by zone')" :aria-label="$t('Filter by zone')" />
          </label>
          <select v-model="kind" class="select select-sm w-36" :aria-label="$t('Filter by type')" @change="reload">
            <option value="">{{ $t('All types') }}</option>
            <option v-for="k in kinds" :key="k" :value="k">{{ k.toUpperCase() }}</option>
          </select>
          <select v-model="status" class="select select-sm w-36" :aria-label="$t('Filter by status')" @change="reload">
            <option value="">{{ $t('All statuses') }}</option>
            <option v-for="s in statuses" :key="s" :value="s">{{ $t(`transfer.${s}`) }}</option>
          </select>
        </div>
        <div class="overflow-x-auto">
          <table class="table table-sm">
            <thead>
              <tr>
                <th>{{ $t('Zone') }}</th>
                <th>{{ $t('Type') }}</th>
                <th>{{ $t('Destination') }}</th>
                <th>{{ $t('Serial') }}</th>
                <th>{{ $t('Duration') }}</th>
                <th>{{ $t('When') }}</th>
                <th>{{ $t('Status') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="t in transfers" :key="t.id" class="hover">
                <td class="font-mono text-sm">
                  <Link v-if="t.zone_id" :href="`/zones/${t.zone_id}`" class="link link-hover">{{ t.zone_name }}</Link>
                  <template v-else>{{ t.zone_name }}</template>
                </td>
                <td><span class="badge badge-soft badge-sm font-mono">{{ t.kind.toUpperCase() }}</span></td>
                <td class="text-sm">
                  <span class="font-mono">{{ t.node ?? '—' }}</span>
                  <span v-if="t.peer" class="text-base-content/60 block font-mono text-xs">{{ t.peer }}</span>
                </td>
                <td class="whitespace-nowrap font-mono text-xs">
                  {{ t.from_serial ?? '—' }} <ArrowRight class="inline size-3" :stroke-width="1.5" :aria-label="$t('to')" /> {{ t.to_serial ?? '—' }}
                </td>
                <td class="font-mono text-xs">{{ duration(t.duration_ms) }}</td>
                <td class="whitespace-nowrap text-xs" :title="t.created_at">{{ when(t.created_at) }}</td>
                <td>
                  <span class="badge badge-soft badge-sm" :class="statusBadge[t.status]" :title="t.message ?? undefined">{{ $t(`transfer.${t.status}`) }}</span>
                  <span v-if="t.message" class="sr-only">{{ t.message }}</span>
                </td>
              </tr>
              <tr v-if="!transfers.length">
                <td colspan="7" class="text-base-content/60 py-8 text-center">
                  {{ filtered() ? $t('No transfers match these filters.') : $t('No transfers recorded yet.') }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-if="transfers.length >= 200" class="text-base-content/60 p-3 text-xs">{{ $t('Showing the latest 200 transfers.') }}</p>
      </div>

      <aside class="card border-base-300 h-fit border">
        <div class="card-body gap-3 p-4">
          <h2 class="text-sm font-semibold">{{ $t('Policy') }}</h2>
          <dl class="space-y-2 text-sm">
            <div v-for="row in policySwitches" :key="row.label">
              <dt class="text-base-content/60 text-xs">{{ $t(row.label) }}</dt>
              <dd>{{ row.value === null ? $t('Local file of each node') : row.value ? $t('On') : $t('Off') }}</dd>
            </div>
            <div>
              <dt class="text-base-content/60 text-xs">{{ $t('Default TSIG key') }}</dt>
              <dd>{{ policy.default_tsig_key_id ? $t('Required') : $t('None') }}</dd>
            </div>
            <div>
              <dt class="text-base-content/60 text-xs">{{ $t('AXFR allowed from') }}</dt>
              <dd class="font-mono text-xs">{{ policy.default_allow.length ? policy.default_allow.join(', ') : '—' }}</dd>
            </div>
            <div>
              <dt class="text-base-content/60 text-xs">{{ $t('Also notify') }}</dt>
              <dd class="font-mono text-xs">{{ policy.also_notify?.length ? policy.also_notify.join(', ') : '—' }}</dd>
            </div>
            <div>
              <dt class="text-base-content/60 text-xs">{{ $t('Catalog zone') }}</dt>
              <dd class="font-mono text-xs">{{ policy.catalog_enabled ? policy.catalog_zone_name : $t('Off') }}</dd>
            </div>
          </dl>
          <Link href="/settings/transfers" class="btn btn-soft btn-sm">
            <Settings2 class="size-4" :stroke-width="1.5" /> {{ $t('Transfer settings') }}
          </Link>
        </div>
      </aside>
    </div>
  </AppLayout>
</template>
