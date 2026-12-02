<script setup lang="ts">
import { Head, Link, router, useForm, usePoll } from '@inertiajs/vue3';
import { onKeyStroke, useClipboard, useIntervalFn } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { Activity, AlertTriangle, Ban, Copy, Download, Eraser, Link2, Plus, RefreshCw, RotateCcw, Trash2, Unlink, Wrench, X } from 'lucide-vue-next';
import { computed, onMounted, ref, watch } from 'vue';
import FormField from '@/Components/FormField.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import TopologyGraph, { type EdgeState } from '../Components/TopologyGraph.vue';
import { canLink, canLinkAny, configStateLabels, formatBytes, formatUptime, type Capabilities, type DriverTest, type LinkableZone, type NodeMetrics } from '../driverTypes';

interface ZoneSync {
    zone_id: string;
    zone_name: string;
    synced_serial: number;
    master_serial: number;
    status: 'pending' | 'syncing' | 'synced' | 'failed';
    lag_ms: number | null;
    last_error: string | null;
    /** DS published by the external engine (PowerDNS enableDnssec). */
    ds: string[];
    /** What the engine could not apply (unmapped records, DNSSEC not enabled). */
    warnings: string[];
    /** Last successful transfer/sync to this node (drives the flowing edge). */
    synced_at?: string | null;
}

interface CacheStats {
    recursion_enabled: boolean;
    entries: number;
    hits: number;
    misses: number;
    hit_ratio: number | null;
}

interface NodeRow {
    id: string;
    name: string;
    cluster: string | null;
    role: string;
    driver_type: string;
    /** Operated through a driver API (docs/13), not magic-dnsd. */
    external: boolean;
    sync_mode: string;
    endpoint: string | null;
    capabilities: Capabilities;
    version: string | null;
    ipv4: string | null;
    ipv6: string | null;
    status: string;
    last_heartbeat_at: string | null;
    cache: CacheStats | null;
    /** Within the user's nodes.manage scope (global role or team cluster). */
    manageable: boolean;
    zones: ZoneSync[];
    /** C11: last heartbeat metrics (magic-dnsd). */
    metrics?: NodeMetrics | null;
    /** C6: applied | pending | local (managed only by the node's TOML). */
    config_state?: 'applied' | 'pending' | 'local' | null;
    /** C5 (Q6). */
    isolation_reason?: string | null;
    isolated_at?: string | null;
    isolated_by?: string | null;
    /** C13: last filter bundle sync of the node (warnings = rules the engine ignored). */
    filter_sync?: { ok: boolean; message: string | null; warnings: string[]; synced_at?: string | null } | null;
}

interface ClusterRow {
    id: string;
    name: string;
    description: string | null;
    default_ttl: number;
    anycast_ipv4: string | null;
    anycast_ipv6: string | null;
    registrable: boolean;
    nodes_count: number;
}

interface Registration {
    token: string;
    expires_at: string;
    /** C19: gateway host:port and node name for the install script; `command` when the server builds it. */
    gateway?: string | null;
    name?: string | null;
    command?: string | null;
}

const props = defineProps<{
    nodes: NodeRow[];
    clusters: ClusterRow[];
    linkableZones: LinkableZone[];
    filters: { cluster: string };
    can: { manage: boolean; manageClusters: boolean; registerUnassigned: boolean };
}>();

// Server-side filter in the query string, so the poll below (which reloads the current URL) keeps it.
const clusterFilter = ref(props.filters.cluster);
watch(clusterFilter, (cluster) => router.get('/topology', { cluster: cluster || undefined }, { preserveState: true, preserveScroll: true, replace: true }));

// shortcut: polling every 10 s; switch to Reverb push when node events are broadcast.
usePoll(10000, { only: ['nodes'] });

type Health = 'synced' | 'syncing' | 'down' | 'idle';

const health = (node: NodeRow): Health => {
    if (node.status === 'offline' || node.zones.some((z) => z.status === 'failed')) return 'down';
    if (node.status !== 'online' && node.status !== 'degraded') return 'idle'; // pending, isolated, maintenance
    return node.status === 'degraded' || node.zones.some((z) => z.status !== 'synced') ? 'syncing' : 'synced';
};

// A transfer in the last minute makes a synced edge flow (primary → replica).
const RECENT_MS = 60_000;
const edgeState = (node: NodeRow): EdgeState => {
    const h = health(node);
    if (h === 'down') return 'down';
    if (h === 'syncing') return 'lagging';
    if (h === 'idle') return 'idle';
    const now = Date.now();
    return node.zones.some((z) => z.synced_at && now - Date.parse(z.synced_at) < RECENT_MS) ? 'flowing' : 'synced';
};
const graphNodes = computed(() => props.nodes.map((n) => ({ id: n.id, name: n.name, statusLabel: trans(`node.${n.status}`), edge: edgeState(n) })));

const statusBadge: Record<string, string> = {
    online: 'badge-success',
    degraded: 'badge-warning',
    offline: 'badge-error',
    isolated: 'badge-neutral',
    synced: 'badge-success',
    syncing: 'badge-warning',
    failed: 'badge-error',
};

const selectedId = ref<string | null>(null);
const selected = computed(() => props.nodes.find((n) => n.id === selectedId.value) ?? null);
onKeyStroke('Escape', () => (selectedId.value = null));
const syncWarnings = (node: NodeRow) => [...(node.filter_sync?.warnings ?? []), ...(node.filter_sync && !node.filter_sync.ok && node.filter_sync.message ? [node.filter_sync.message] : [])];
const formatUs = (us: number | null | undefined) => (us == null ? '—' : us < 1000 ? `${us} µs` : `${(us / 1000).toFixed(1)} ms`);

// Isolate (Q6): optional reason, shown in the drawer, the audit log and the incident timeline.
const isolateDialog = ref<HTMLDialogElement | null>(null);
const isolateForm = useForm({ reason: '' });
const openIsolate = () => {
    isolateForm.reset();
    isolateForm.clearErrors();
    isolateDialog.value?.showModal();
};
const isolate = (node: NodeRow) =>
    isolateForm
        .transform((d) => ({ reason: d.reason.trim() || null }))
        .post(`/nodes/${node.id}/isolate`, { preserveScroll: true, onSuccess: () => isolateDialog.value?.close() });

const formatLag = (ms: number | null) => (ms === null ? '—' : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`);
const formatTime = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '—');
const syncedCount = (node: NodeRow) => node.zones.filter((z) => z.status === 'synced').length;
const formatCount = (value: number) => value.toLocaleString();
const formatRatio = (ratio: number | null) => (ratio === null ? '—' : `${(ratio * 100).toFixed(1)}%`);

const flushForm = useForm({ domain: '' });
const flushCache = (node: NodeRow) =>
    flushForm
        .transform((data) => ({ domain: data.domain.trim() || null }))
        .post(`/nodes/${node.id}/cache/flush`, { preserveScroll: true, onSuccess: () => flushForm.reset() });
watch(selectedId, () => {
    flushForm.reset();
    flushForm.clearErrors();
    driverTest.value = null;
    zoneToLink.value = '';
});

// External nodes (docs/13 §4): driver test, zone links.
const driverTest = ref<DriverTest | null>(null);
const testDriver = (node: NodeRow) =>
    router.post(`/nodes/${node.id}/driver/test`, {}, {
        preserveScroll: true,
        onFlash: (flash) => (driverTest.value = (flash.driverTest as DriverTest | undefined) ?? null),
    });
const canFlush = (node: NodeRow) => Boolean(node.capabilities.cache_flush) && (node.external || Boolean(node.cache?.recursion_enabled));
const linksZones = (node: NodeRow) => node.external && node.sync_mode === 'managed' && canLinkAny(node.capabilities);
const zoneToLink = ref('');
const linkCandidates = computed(() =>
    selected.value ? props.linkableZones.filter((z) => canLink(selected.value!.capabilities, z.type) && !selected.value!.zones.some((s) => s.zone_id === z.id)) : [],
);
const setLinks = (node: NodeRow, zoneIds: string[]) => router.put(`/nodes/${node.id}/zones`, { zones: zoneIds }, { preserveScroll: true });
const linkZone = (node: NodeRow) => zoneToLink.value && setLinks(node, [...node.zones.map((z) => z.zone_id), zoneToLink.value]);
const unlinkZone = (node: NodeRow, zone: ZoneSync) => {
    if (confirm(trans('Unlink :zone? It will be removed from the server.', { zone: zone.zone_name }))) {
        setLinks(node, node.zones.filter((z) => z.zone_id !== zone.zone_id).map((z) => z.zone_id));
    }
};

// Deep links from Tela 4: ?node=<id> opens the drawer, ?register=1 the token dialog.
onMounted(() => {
    const query = new URLSearchParams(window.location.search);
    if (query.get('node')) selectedId.value = query.get('node');
    if (query.get('register') && props.can.manage) openTokenDialog();
});

const post = (url: string) => router.post(url, {}, { preserveScroll: true });
const endMaintenance = (node: NodeRow) => router.delete(`/nodes/${node.id}/maintenance`, { preserveScroll: true });
const removeNode = (node: NodeRow) => {
    if (confirm(trans('Remove node :name? It must register again with a new token.', { name: node.name }))) {
        router.delete(`/nodes/${node.id}`, { preserveScroll: true, onSuccess: () => (selectedId.value = null) });
    }
};

const tokenDialog = ref<HTMLDialogElement | null>(null);
const tokenForm = useForm({ name: '', cluster_id: '' });
const registrableClusters = computed(() => props.clusters.filter((c) => c.registrable));
const registration = ref<Registration | null>(null);
const { copy, copied } = useClipboard();
const openTokenDialog = () => {
    tokenForm.reset();
    tokenForm.clearErrors();
    // Team members without the global permission must pick one of their clusters.
    if (!props.can.registerUnassigned) tokenForm.cluster_id = registrableClusters.value[0]?.id ?? '';
    registration.value = null;
    tokenDialog.value?.showModal();
};
const issueToken = () =>
    tokenForm
        .transform((data) => ({ name: data.name || null, cluster_id: data.cluster_id || null }))
        .post('/nodes/tokens', {
            preserveScroll: true,
            onFlash: (flash) => (registration.value = (flash.registration as Registration | undefined) ?? null),
        });
// D7: install command of C19 (falls back to the plain register command until the server sends the gateway).
const installCommand = computed(() => {
    const r = registration.value;
    if (!r) return '';
    if (r.command) return r.command;
    if (!r.gateway) return `magic-dnsd --register ${r.token}`;
    const name = r.name || tokenForm.name;
    return `curl -fsSL ${window.location.origin}/install/node.sh | sudo sh -s -- --token ${r.token} --gateway ${r.gateway}${name ? ` --name ${name}` : ''}`;
});

// Active wait: after issuing the token, reload the nodes every 3 s until a new node shows up online.
const knownNodes = ref(new Set<string>());
const registered = computed(() =>
    registration.value ? (props.nodes.find((n) => !knownNodes.value.has(n.id) && n.status === 'online') ?? null) : null,
);
const remaining = ref(0);
const { pause: stopWaiting, resume: startWaiting } = useIntervalFn(
    () => {
        if (!registration.value) return stopWaiting();
        remaining.value = Math.max(0, Math.round((Date.parse(registration.value.expires_at) - Date.now()) / 1000));
        if (registered.value || remaining.value === 0 || !tokenDialog.value?.open) return stopWaiting();
        if (remaining.value % 3 === 0) router.reload({ only: ['nodes'] });
    },
    1000,
    { immediate: false },
);
watch(registration, (value) => {
    if (!value) return;
    knownNodes.value = new Set(props.nodes.map((n) => n.id));
    remaining.value = Math.max(0, Math.round((Date.parse(value.expires_at) - Date.now()) / 1000));
    startWaiting();
});
const countdown = computed(() => `${Math.floor(remaining.value / 60)}:${String(remaining.value % 60).padStart(2, '0')}`);

const clusterForm = useForm({ name: '', description: '', default_ttl: 300, anycast_ipv4: '', anycast_ipv6: '' });
const createCluster = () =>
    clusterForm
        .transform((data) => ({ ...data, anycast_ipv4: data.anycast_ipv4 || null, anycast_ipv6: data.anycast_ipv6 || null }))
        .post('/clusters', { preserveScroll: true, onSuccess: () => clusterForm.reset() });
const removeCluster = (cluster: ClusterRow) => {
    if (confirm(trans('Delete cluster :name?', { name: cluster.name }))) router.delete(`/clusters/${cluster.id}`, { preserveScroll: true });
};
</script>

<template>
  <Head :title="$t('Topology & Replication')" />
  <AppLayout :title="$t('Topology & Replication')">
    <div class="mb-4 flex items-center gap-2">
      <select v-model="clusterFilter" class="select select-sm w-auto" :aria-label="$t('Filter by cluster')">
        <option value="">{{ $t('All clusters') }}</option>
        <option v-for="cluster in clusters" :key="cluster.id" :value="cluster.id">{{ cluster.name }}</option>
      </select>
      <button v-if="can.manage" class="btn btn-primary btn-sm ml-auto" @click="openTokenDialog">
        <Plus class="size-4" :stroke-width="1.5" /> {{ $t('Add node') }}
      </button>
    </div>

    <div class="grid gap-4 lg:grid-cols-3">
      <div class="card border-base-300 border lg:col-span-2">
        <div class="h-96 p-2">
          <TopologyGraph :nodes="graphNodes" :selected-id="selectedId" :center-label="$t('Control Plane')" @select="selectedId = $event" />
        </div>
        <div class="text-base-content/70 flex flex-wrap gap-4 px-4 pb-3 text-xs">
          <span class="flex items-center gap-1"><span class="border-success inline-block w-5 border-t-2 border-dotted" /> {{ $t('Transferring') }}</span>
          <span class="flex items-center gap-1"><span class="bg-success inline-block h-0.5 w-5" /> {{ $t('Synced') }}</span>
          <span class="flex items-center gap-1"><span class="border-warning inline-block w-5 border-t-2 border-dashed" /> {{ $t('Syncing or degraded') }}</span>
          <span class="flex items-center gap-1"><span class="bg-error inline-block h-0.5 w-5" /> {{ $t('Offline or failed') }}</span>
        </div>
      </div>

      <div class="card border-base-300 border p-4">
        <h2 class="mb-3 text-sm font-semibold">{{ $t('Clusters') }}</h2>
        <ul class="divide-base-300 mb-3 divide-y text-sm">
          <li v-for="cluster in clusters" :key="cluster.id" class="flex items-center gap-2 py-2">
            <div class="min-w-0 flex-1">
              <p class="truncate font-medium">{{ cluster.name }}</p>
              <p class="text-base-content/60 truncate text-xs">
                {{ $t(':count nodes', { count: String(cluster.nodes_count) }) }} · <span class="font-mono">TTL {{ cluster.default_ttl }}</span>
              </p>
              <p v-if="cluster.anycast_ipv4 || cluster.anycast_ipv6" class="text-base-content/60 truncate font-mono text-xs">
                {{ [cluster.anycast_ipv4, cluster.anycast_ipv6].filter(Boolean).join(' · ') }}
              </p>
            </div>
            <button v-if="can.manageClusters" class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" @click="removeCluster(cluster)">
              <Trash2 class="size-4" :stroke-width="1.5" />
            </button>
          </li>
          <li v-if="!clusters.length" class="text-base-content/60 py-2">{{ $t('No clusters yet.') }}</li>
        </ul>
        <form v-if="can.manageClusters" class="space-y-2" @submit.prevent="createCluster">
          <FormField id="cluster-name" :label="$t('New cluster')" :error="clusterForm.errors.name">
            <input id="cluster-name" v-model="clusterForm.name" class="input input-sm w-full" :class="{ 'is-invalid': clusterForm.errors.name }" required maxlength="100" />
          </FormField>
          <FormField id="cluster-ttl" :label="$t('Default TTL (seconds)')" :error="clusterForm.errors.default_ttl">
            <input id="cluster-ttl" v-model.number="clusterForm.default_ttl" type="number" min="0" class="input input-sm w-full font-mono" :class="{ 'is-invalid': clusterForm.errors.default_ttl }" required />
          </FormField>
          <FormField id="cluster-anycast-ipv4" :label="$t('Anycast IPv4 (optional)')" :error="clusterForm.errors.anycast_ipv4">
            <input id="cluster-anycast-ipv4" v-model="clusterForm.anycast_ipv4" class="input input-sm w-full font-mono" :class="{ 'is-invalid': clusterForm.errors.anycast_ipv4 }" placeholder="192.0.2.53" />
          </FormField>
          <FormField id="cluster-anycast-ipv6" :label="$t('Anycast IPv6 (optional)')" :error="clusterForm.errors.anycast_ipv6">
            <input id="cluster-anycast-ipv6" v-model="clusterForm.anycast_ipv6" class="input input-sm w-full font-mono" :class="{ 'is-invalid': clusterForm.errors.anycast_ipv6 }" placeholder="2001:db8::53" />
          </FormField>
          <button type="submit" class="btn btn-soft btn-sm w-full" :disabled="clusterForm.processing">{{ $t('Create') }}</button>
        </form>
      </div>
    </div>

    <div class="card border-base-300 mt-4 overflow-x-auto border">
      <table class="table">
        <thead>
          <tr>
            <th>{{ $t('Node') }}</th>
            <th>{{ $t('Cluster') }}</th>
            <th>{{ $t('Status') }}</th>
            <th>{{ $t('Version') }}</th>
            <th>{{ $t('Zones') }}</th>
            <th>{{ $t('Last heartbeat') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="node in nodes" :key="node.id" class="hover">
            <td><button class="link link-hover font-mono" @click="selectedId = node.id">{{ node.name }}</button></td>
            <td>{{ node.cluster ?? '—' }}</td>
            <td><span class="badge badge-soft badge-sm" :class="statusBadge[node.status]">{{ $t(`node.${node.status}`) }}</span></td>
            <td class="font-mono text-sm">{{ node.version ?? '—' }}</td>
            <td class="font-mono text-sm">{{ syncedCount(node) }}/{{ node.zones.length }}</td>
            <td class="text-sm">{{ formatTime(node.last_heartbeat_at) }}</td>
          </tr>
          <tr v-if="!nodes.length">
            <td colspan="6" class="text-base-content/60 py-8 text-center">{{ $t('No nodes yet.') }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <aside
      v-if="selected"
      class="bg-base-100 border-base-300 fixed inset-y-0 right-0 z-50 w-full max-w-xl overflow-y-auto border-l p-5 shadow-xl"
      role="dialog"
      :aria-label="selected.name"
    >
      <div class="mb-4 flex items-center gap-2">
        <h2 class="truncate font-mono text-lg font-semibold">{{ selected.name }}</h2>
        <span class="badge badge-soft badge-sm" :class="statusBadge[selected.status]">{{ $t(`node.${selected.status}`) }}</span>
        <button class="btn btn-text btn-sm btn-square ml-auto" :aria-label="$t('Close')" @click="selectedId = null">
          <X class="size-4" :stroke-width="1.5" />
        </button>
      </div>

      <div v-if="selected.status === 'isolated'" class="alert alert-soft alert-error mb-4 flex-col items-start gap-1 text-sm" role="status">
        <p class="font-medium">{{ $t('Node isolated') }}<span v-if="selected.isolated_at" class="font-normal"> · {{ formatTime(selected.isolated_at) }}</span><span v-if="selected.isolated_by" class="font-normal"> · {{ selected.isolated_by }}</span></p>
        <p>{{ selected.isolation_reason || $t('No reason given.') }}</p>
      </div>

      <section v-if="selected.metrics" class="mb-5 grid grid-cols-3 gap-2" :aria-label="$t('Heartbeat metrics')">
        <div v-for="m in [
          { label: 'CPU', value: selected.metrics.cpu_percent == null ? '—' : `${selected.metrics.cpu_percent.toFixed(1)}%` },
          { label: $t('RAM (RSS)'), value: formatBytes(selected.metrics.rss_bytes) },
          { label: 'QPS', value: selected.metrics.qps == null ? '—' : selected.metrics.qps.toLocaleString() },
          { label: $t('Sockets'), value: selected.metrics.sockets == null ? '—' : String(selected.metrics.sockets) },
          { label: 'p50 / p99', value: `${formatUs(selected.metrics.latency_p50_us)} / ${formatUs(selected.metrics.latency_p99_us)}` },
          { label: $t('Uptime'), value: formatUptime(selected.metrics.uptime_seconds) },
        ]" :key="m.label" class="bg-base-200/60 rounded-lg px-3 py-2">
          <p class="text-base-content/60 text-[11px] uppercase tracking-wide">{{ m.label }}</p>
          <p class="truncate font-mono text-sm font-medium">{{ m.value }}</p>
        </div>
      </section>

      <dl class="mb-5 grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
        <template v-if="selected.config_state">
          <dt class="text-base-content/60">{{ $t('Configuration') }}</dt>
          <dd>
            <span class="badge badge-soft badge-sm" :class="{ 'badge-success': selected.config_state === 'applied', 'badge-warning': selected.config_state === 'pending' }">
              {{ $t(configStateLabels[selected.config_state]) }}
            </span>
          </dd>
        </template>
        <dt class="text-base-content/60">{{ $t('Driver') }}</dt>
        <dd class="font-mono">{{ selected.driver_type }}</dd>
        <dt class="text-base-content/60">{{ $t('Version') }}</dt>
        <dd class="font-mono">{{ selected.version ?? '—' }}</dd>
        <dt class="text-base-content/60">IPv4</dt>
        <dd class="font-mono">{{ selected.ipv4 ?? '—' }}</dd>
        <dt class="text-base-content/60">IPv6</dt>
        <dd class="font-mono">{{ selected.ipv6 ?? '—' }}</dd>
        <dt class="text-base-content/60">{{ $t('Role') }}</dt>
        <dd>{{ selected.role }}</dd>
        <dt class="text-base-content/60">{{ $t('Last heartbeat') }}</dt>
        <dd>{{ formatTime(selected.last_heartbeat_at) }}</dd>
        <template v-if="selected.external">
          <dt class="text-base-content/60">{{ $t('Mode') }}</dt>
          <dd>{{ $t(`sync_mode.${selected.sync_mode}`) }}</dd>
          <dt class="text-base-content/60">{{ $t('Endpoint') }}</dt>
          <dd class="truncate font-mono">{{ selected.endpoint ?? '—' }}</dd>
        </template>
      </dl>

      <section v-if="syncWarnings(selected).length" class="alert alert-soft alert-warning mb-5 flex-col items-start gap-1 text-sm" role="status">
        <p class="flex items-center gap-1 font-medium"><AlertTriangle class="size-4" :stroke-width="1.5" /> {{ $t('Filter sync warnings') }}</p>
        <ul class="list-disc space-y-0.5 ps-5 text-xs">
          <li v-for="(w, i) in syncWarnings(selected)" :key="i">{{ w }}</li>
        </ul>
      </section>

      <section v-if="selected.cache" class="border-base-300 mb-5 rounded-[13px] border p-4">
        <h3 class="mb-2 text-sm font-semibold">{{ $t('Cache') }}</h3>
        <p v-if="!selected.cache.recursion_enabled" class="text-base-content/60 text-sm">{{ $t('Recursion disabled on this node.') }}</p>
        <dl v-else class="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
          <dt class="text-base-content/60">{{ $t('Entries') }}</dt>
          <dd class="font-mono">{{ formatCount(selected.cache.entries) }}</dd>
          <dt class="text-base-content/60">{{ $t('Hit ratio') }}</dt>
          <dd class="font-mono">{{ formatRatio(selected.cache.hit_ratio) }}</dd>
          <dt class="text-base-content/60">{{ $t('Hits / misses') }}</dt>
          <dd class="font-mono">{{ formatCount(selected.cache.hits) }} / {{ formatCount(selected.cache.misses) }}</dd>
        </dl>
      </section>

      <div v-if="selected.manageable" class="mb-5 flex flex-wrap gap-2">
        <button class="btn btn-soft btn-sm" @click="post(`/nodes/${selected.id}/resync`)">
          <RefreshCw class="size-4" :stroke-width="1.5" /> {{ $t('Force resynchronization') }}
        </button>
        <button v-if="selected.status === 'isolated'" class="btn btn-soft btn-success btn-sm" @click="post(`/nodes/${selected.id}/reactivate`)">
          <RotateCcw class="size-4" :stroke-width="1.5" /> {{ $t('Reactivate') }}
        </button>
        <button v-else-if="selected.status !== 'maintenance'" class="btn btn-soft btn-error btn-sm" @click="openIsolate">
          <Ban class="size-4" :stroke-width="1.5" /> {{ $t('Isolate node') }}
        </button>
        <button v-if="selected.status === 'maintenance'" class="btn btn-soft btn-success btn-sm" @click="endMaintenance(selected)">
          <RotateCcw class="size-4" :stroke-width="1.5" /> {{ $t('End maintenance') }}
        </button>
        <button v-else-if="['online', 'degraded', 'offline'].includes(selected.status)" class="btn btn-soft btn-sm" @click="post(`/nodes/${selected.id}/maintenance`)">
          <Wrench class="size-4" :stroke-width="1.5" /> {{ $t('Enter maintenance') }}
        </button>
        <button class="btn btn-soft btn-sm" @click="testDriver(selected)">
          <Activity class="size-4" :stroke-width="1.5" /> {{ $t('Test driver') }}
        </button>
        <Link v-if="selected.capabilities.import_zones" :href="`/nodes/${selected.id}/import`" class="btn btn-soft btn-sm">
          <Download class="size-4" :stroke-width="1.5" /> {{ $t('Import zones') }}
        </Link>
        <button class="btn btn-error btn-sm" @click="removeNode(selected)">
          <Trash2 class="size-4" :stroke-width="1.5" /> {{ $t('Remove node') }}
        </button>
      </div>

      <div v-if="driverTest && driverTest.node_id === selected.id" class="alert alert-soft mb-5 text-sm" :class="driverTest.ok ? 'alert-success' : 'alert-error'" role="status">
        {{ driverTest.message }}
        <span v-if="driverTest.version" class="font-mono">· {{ driverTest.version }}</span>
        <span v-if="driverTest.latency_ms !== null" class="font-mono">· {{ driverTest.latency_ms }} ms</span>
      </div>

      <form v-if="selected.manageable && canFlush(selected)" class="mb-5" @submit.prevent="flushCache(selected)">
        <div class="flex gap-2">
          <input
            v-model="flushForm.domain"
            class="input input-sm min-w-0 flex-1 font-mono"
            :class="{ 'is-invalid': flushForm.errors.domain }"
            :aria-label="$t('Domain (optional, empty flushes all)')"
            :placeholder="$t('Domain (optional, empty flushes all)')"
            maxlength="255"
          />
          <button type="submit" class="btn btn-soft btn-sm" :disabled="flushForm.processing">
            <Eraser class="size-4" :stroke-width="1.5" /> {{ $t('Flush cache') }}
          </button>
        </div>
        <p v-if="flushForm.errors.domain" class="text-error mt-1 text-xs" role="alert">{{ flushForm.errors.domain }}</p>
      </form>

      <div class="border-base-300 overflow-x-auto rounded-[13px] border">
        <table class="table table-sm">
          <thead>
            <tr>
              <th>{{ $t('Zone') }}</th>
              <th>{{ $t('Local serial') }}</th>
              <th>{{ $t('Master serial') }}</th>
              <th>{{ $t('Status') }}</th>
              <th>{{ $t('Lag') }}</th>
              <th v-if="selected.manageable && linksZones(selected)"><span class="sr-only">{{ $t('Actions') }}</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="zone in selected.zones" :key="zone.zone_id">
              <td class="font-mono">{{ zone.zone_name }}</td>
              <td class="font-mono">{{ zone.synced_serial }}</td>
              <td class="font-mono">{{ zone.master_serial }}</td>
              <td>
                <span class="badge badge-soft badge-sm" :class="statusBadge[zone.status]">{{ $t(`sync.${zone.status}`) }}</span>
                <p v-if="zone.last_error" class="text-error mt-1 max-w-48 break-words text-xs">{{ zone.last_error }}</p>
                <p v-for="(warning, i) in zone.warnings" :key="`w${i}`" class="text-warning mt-1 max-w-48 break-words text-xs">{{ warning }}</p>
                <p v-for="ds in zone.ds" :key="ds" class="text-base-content/60 mt-1 max-w-48 break-all font-mono text-xs" :title="$t('DS published by the server')">{{ ds }}</p>
              </td>
              <td class="font-mono">{{ formatLag(zone.lag_ms) }}</td>
              <td v-if="selected.manageable && linksZones(selected)" class="text-right">
                <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Unlink zone')" @click="unlinkZone(selected, zone)">
                  <Unlink class="size-4" :stroke-width="1.5" />
                </button>
              </td>
            </tr>
            <tr v-if="!selected.zones.length">
              <td colspan="6" class="text-base-content/60 py-6 text-center">{{ selected.external ? $t('No linked zones.') : $t('No zone reports yet.') }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <form v-if="selected.manageable && linksZones(selected)" class="mt-3 flex gap-2" @submit.prevent="linkZone(selected)">
        <select v-model="zoneToLink" class="select select-sm min-w-0 flex-1 font-mono" :aria-label="$t('Zone to link')">
          <option value="">{{ $t('Link a zone…') }}</option>
          <option v-for="zone in linkCandidates" :key="zone.id" :value="zone.id">{{ zone.name }}</option>
        </select>
        <button type="submit" class="btn btn-soft btn-sm" :disabled="!zoneToLink">
          <Link2 class="size-4" :stroke-width="1.5" /> {{ $t('Link') }}
        </button>
      </form>
    </aside>

    <dialog ref="isolateDialog" class="bg-base-100 text-base-content m-auto w-full max-w-md rounded-[13px] p-0 backdrop:bg-black/40" :aria-label="$t('Isolate node')">
      <form v-if="selected" class="space-y-3 p-5" @submit.prevent="isolate(selected)">
        <h2 class="text-lg font-semibold">{{ $t('Isolate :name?', { name: selected.name }) }}</h2>
        <p class="text-base-content/70 text-sm">{{ $t('The node stops receiving zones, filters and configuration until it is reactivated.') }}</p>
        <FormField id="isolate-reason" :label="$t('Reason (optional)')" :error="isolateForm.errors.reason">
          <textarea id="isolate-reason" v-model="isolateForm.reason" rows="3" maxlength="255" class="textarea w-full" :placeholder="$t('e.g. kernel maintenance')" />
        </FormField>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="isolateDialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-error btn-sm" :disabled="isolateForm.processing"><Ban class="size-4" :stroke-width="1.5" /> {{ $t('Isolate node') }}</button>
        </div>
      </form>
    </dialog>

    <dialog ref="tokenDialog"
 class="bg-base-100 m-auto text-base-content w-full max-w-md rounded-[13px] p-0 backdrop:bg-black/40">
      <div v-if="registration && registered" class="space-y-3 p-5" role="status">
        <h2 class="flex items-center gap-2 text-lg font-semibold"><span class="bg-success size-2.5 rounded-full" aria-hidden="true" /> {{ $t('Node registered') }}</h2>
        <p class="text-sm">{{ $t(':name is online and receiving its zones.', { name: registered.name }) }}</p>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-soft btn-sm" @click="selectedId = registered.id; tokenDialog?.close()">{{ $t('Open node') }}</button>
          <button type="button" class="btn btn-primary btn-sm" @click="tokenDialog?.close()">{{ $t('Done') }}</button>
        </div>
      </div>
      <div v-else-if="registration" class="space-y-3 p-5">
        <h2 class="text-lg font-semibold">{{ $t('Install the node') }}</h2>
        <p class="text-base-content/70 text-sm">
          {{ $t('Run on the new node as root. The token is shown only once and expires at :time.', { time: formatTime(registration.expires_at) }) }}
        </p>
        <div class="bg-base-200 flex items-center gap-2 rounded-lg p-2">
          <code class="min-w-0 flex-1 break-all font-mono text-sm">{{ installCommand }}</code>
          <button class="btn btn-text btn-sm btn-square" :aria-label="$t('Copy')" @click="copy(installCommand)">
            <Copy class="size-4" :stroke-width="1.5" />
          </button>
        </div>
        <p v-if="copied" class="text-success text-xs" role="status">{{ $t('Copied.') }}</p>
        <p v-if="remaining > 0" class="text-base-content/70 flex items-center gap-2 text-sm" role="status" aria-live="polite">
          <span class="loading loading-spinner loading-xs" aria-hidden="true" />
          {{ $t('Waiting for the node to register…') }}
          <span class="text-base-content/60 ml-auto font-mono text-xs" :title="$t('Token expires in')">{{ countdown }}</span>
        </p>
        <p v-else class="text-warning text-sm" role="alert">{{ $t('The token expired. Generate a new one.') }}</p>
        <div class="flex justify-end pt-2">
          <button type="button" class="btn btn-primary btn-sm" @click="tokenDialog?.close()">{{ $t('Close') }}</button>
        </div>

      </div>
      <form v-else class="space-y-3 p-5" @submit.prevent="issueToken">
        <h2 class="text-lg font-semibold">{{ $t('Add node') }}</h2>
        <FormField id="node-name" :label="$t('Node name (optional)')" :error="tokenForm.errors.name">
          <input id="node-name" v-model="tokenForm.name" class="input w-full font-mono" :class="{ 'is-invalid': tokenForm.errors.name }" placeholder="ns1.edge.corp" maxlength="100" />
        </FormField>
        <FormField id="node-cluster" :label="$t('Cluster')" :error="tokenForm.errors.cluster_id">
          <select id="node-cluster" v-model="tokenForm.cluster_id" class="select w-full">
            <option v-if="can.registerUnassigned" value="">{{ $t('No cluster') }}</option>
            <option v-for="cluster in registrableClusters" :key="cluster.id" :value="cluster.id">{{ cluster.name }}</option>
          </select>
        </FormField>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="tokenDialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="tokenForm.processing">{{ $t('Generate token') }}</button>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
