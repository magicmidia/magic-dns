<script setup lang="ts">
import { Head, router, useForm, usePoll } from '@inertiajs/vue3';
import { onKeyStroke, useClipboard } from '@vueuse/core';
import { GraphChart } from 'echarts/charts';
import { TooltipComponent } from 'echarts/components';
import { format, use, type ECElementEvent } from 'echarts/core';
import { CanvasRenderer } from 'echarts/renderers';
import { trans } from 'laravel-vue-i18n';
import { Ban, Copy, Plus, RefreshCw, RotateCcw, Trash2, X } from 'lucide-vue-next';
import { computed, ref, watch } from 'vue';
import VChart from 'vue-echarts';
import FormField from '@/Components/FormField.vue';
import { isDark } from '@/composables/useTheme';
import AppLayout from '@/Layouts/AppLayout.vue';

use([GraphChart, TooltipComponent, CanvasRenderer]);

interface ZoneSync {
    zone_id: string;
    zone_name: string;
    synced_serial: number;
    master_serial: number;
    status: 'pending' | 'syncing' | 'synced' | 'failed';
    lag_ms: number | null;
}

interface NodeRow {
    id: string;
    name: string;
    cluster: string | null;
    role: string;
    driver_type: string;
    version: string | null;
    ipv4: string | null;
    ipv6: string | null;
    status: string;
    last_heartbeat_at: string | null;
    zones: ZoneSync[];
}

interface ClusterRow {
    id: string;
    name: string;
    description: string | null;
    nodes_count: number;
}

interface Registration {
    token: string;
    expires_at: string;
}

const props = defineProps<{ nodes: NodeRow[]; clusters: ClusterRow[]; can: { manage: boolean } }>();

// shortcut: polling every 10 s; switch to Reverb push when node events are broadcast.
usePoll(10000, { only: ['nodes'] });

type Health = 'synced' | 'syncing' | 'down' | 'idle';

const health = (node: NodeRow): Health => {
    if (node.status === 'offline' || node.zones.some((z) => z.status === 'failed')) return 'down';
    if (node.status !== 'online' && node.status !== 'degraded') return 'idle'; // pending, isolated, maintenance
    return node.status === 'degraded' || node.zones.some((z) => z.status !== 'synced') ? 'syncing' : 'synced';
};

const statusBadge: Record<string, string> = {
    online: 'badge-success',
    degraded: 'badge-warning',
    offline: 'badge-error',
    isolated: 'badge-neutral',
    synced: 'badge-success',
    syncing: 'badge-warning',
    failed: 'badge-error',
};

// ECharts draws on canvas and cannot read CSS variables (or oklch): resolve the theme tokens to rgb.
const readColor = (variable: string, alpha = 1): string => {
    const value = getComputedStyle(document.documentElement).getPropertyValue(variable).trim();
    const ctx = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
    if (!ctx) return value;
    ctx.fillStyle = value;
    ctx.fillRect(0, 0, 1, 1);
    const [r, g, b] = ctx.getImageData(0, 0, 1, 1).data;
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
};
const readPalette = () => ({
    synced: readColor('--color-success'),
    syncing: readColor('--color-warning'),
    down: readColor('--color-error'),
    idle: readColor('--color-base-content', 0.35),
    primary: readColor('--color-primary'),
    text: readColor('--color-base-content'),
});
const palette = ref(readPalette());
watch(isDark, () => (palette.value = readPalette()), { flush: 'post' });

const option = computed(() => {
    const c = palette.value;
    const count = Math.max(props.nodes.length, 1);
    const nodes = props.nodes.map((node, i) => {
        const angle = (2 * Math.PI * i) / count - Math.PI / 2;
        return {
            id: node.id,
            name: node.name,
            value: trans(`node.${node.status}`),
            x: Math.cos(angle) * 200,
            y: Math.sin(angle) * 200,
            symbolSize: 34,
            itemStyle: { color: c[health(node)] },
        };
    });

    return {
        tooltip: {
            formatter: (params: unknown) => {
                const p = params as { dataType?: string; name: string; value?: string };
                return p.dataType === 'edge' ? '' : format.encodeHTML(p.value ? `${p.name} · ${p.value}` : p.name);
            },
        },
        series: [
            {
                type: 'graph',
                layout: 'none',
                roam: true,
                zoom: 0.7, // leave room for symbols and labels around the fitted ring
                label: { show: true, position: 'bottom', color: c.text, fontFamily: 'Geist Mono Variable, monospace' },
                data: [{ id: 'control-plane', name: trans('Control Plane'), x: 0, y: 0, symbolSize: 56, itemStyle: { color: c.primary } }, ...nodes],
                links: props.nodes.map((node) => ({
                    source: 'control-plane',
                    target: node.id,
                    lineStyle: { color: c[health(node)], width: 2, type: health(node) === 'syncing' ? 'dashed' : 'solid' },
                })),
            },
        ],
    };
});

const selectedId = ref<string | null>(null);
const selected = computed(() => props.nodes.find((n) => n.id === selectedId.value) ?? null);
const onChartClick = (event: ECElementEvent) => {
    const id = (event.data as { id?: string } | undefined)?.id;
    if (event.dataType === 'node' && id && id !== 'control-plane') selectedId.value = id;
};
onKeyStroke('Escape', () => (selectedId.value = null));

const formatLag = (ms: number | null) => (ms === null ? '—' : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`);
const formatTime = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '—');
const syncedCount = (node: NodeRow) => node.zones.filter((z) => z.status === 'synced').length;

const post = (url: string) => router.post(url, {}, { preserveScroll: true });

const tokenDialog = ref<HTMLDialogElement | null>(null);
const tokenForm = useForm({ name: '', cluster_id: '' });
const registration = ref<Registration | null>(null);
const { copy, copied } = useClipboard();
const openTokenDialog = () => {
    tokenForm.reset();
    tokenForm.clearErrors();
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
const installCommand = computed(() => (registration.value ? `magic-dnsd --register ${registration.value.token}` : ''));

const clusterForm = useForm({ name: '', description: '' });
const createCluster = () => clusterForm.post('/clusters', { preserveScroll: true, onSuccess: () => clusterForm.reset() });
const removeCluster = (cluster: ClusterRow) => {
    if (confirm(trans('Delete cluster :name?', { name: cluster.name }))) router.delete(`/clusters/${cluster.id}`, { preserveScroll: true });
};
</script>

<template>
  <Head :title="$t('Topology & Replication')" />
  <AppLayout :title="$t('Topology & Replication')">
    <div class="mb-4 flex items-center">
      <button v-if="can.manage" class="btn btn-primary btn-sm ml-auto" @click="openTokenDialog">
        <Plus class="size-4" :stroke-width="1.5" /> {{ $t('Add node') }}
      </button>
    </div>

    <div class="grid gap-4 lg:grid-cols-3">
      <div class="card border-base-300 border lg:col-span-2">
        <div class="h-96">
          <VChart class="size-full" :option="option" autoresize :aria-label="$t('Replication graph')" @click="onChartClick" />
        </div>
        <div class="text-base-content/70 flex flex-wrap gap-4 px-4 pb-3 text-xs">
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
              <p class="text-base-content/60 truncate text-xs">{{ $t(':count nodes', { count: String(cluster.nodes_count) }) }}</p>
            </div>
            <button v-if="can.manage" class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" @click="removeCluster(cluster)">
              <Trash2 class="size-4" :stroke-width="1.5" />
            </button>
          </li>
          <li v-if="!clusters.length" class="text-base-content/60 py-2">{{ $t('No clusters yet.') }}</li>
        </ul>
        <form v-if="can.manage" class="space-y-2" @submit.prevent="createCluster">
          <FormField id="cluster-name" :label="$t('New cluster')" :error="clusterForm.errors.name">
            <input id="cluster-name" v-model="clusterForm.name" class="input input-sm w-full" :class="{ 'is-invalid': clusterForm.errors.name }" required maxlength="100" />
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

      <dl class="mb-5 grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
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
      </dl>

      <div v-if="can.manage" class="mb-5 flex flex-wrap gap-2">
        <button class="btn btn-soft btn-sm" @click="post(`/nodes/${selected.id}/resync`)">
          <RefreshCw class="size-4" :stroke-width="1.5" /> {{ $t('Force resynchronization') }}
        </button>
        <button v-if="selected.status === 'isolated'" class="btn btn-soft btn-success btn-sm" @click="post(`/nodes/${selected.id}/reactivate`)">
          <RotateCcw class="size-4" :stroke-width="1.5" /> {{ $t('Reactivate') }}
        </button>
        <button v-else class="btn btn-soft btn-error btn-sm" @click="post(`/nodes/${selected.id}/isolate`)">
          <Ban class="size-4" :stroke-width="1.5" /> {{ $t('Isolate node') }}
        </button>
      </div>

      <div class="border-base-300 overflow-x-auto rounded-[13px] border">
        <table class="table table-sm">
          <thead>
            <tr>
              <th>{{ $t('Zone') }}</th>
              <th>{{ $t('Local serial') }}</th>
              <th>{{ $t('Master serial') }}</th>
              <th>{{ $t('Status') }}</th>
              <th>{{ $t('Lag') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="zone in selected.zones" :key="zone.zone_id">
              <td class="font-mono">{{ zone.zone_name }}</td>
              <td class="font-mono">{{ zone.synced_serial }}</td>
              <td class="font-mono">{{ zone.master_serial }}</td>
              <td><span class="badge badge-soft badge-sm" :class="statusBadge[zone.status]">{{ $t(`sync.${zone.status}`) }}</span></td>
              <td class="font-mono">{{ formatLag(zone.lag_ms) }}</td>
            </tr>
            <tr v-if="!selected.zones.length">
              <td colspan="5" class="text-base-content/60 py-6 text-center">{{ $t('No zone reports yet.') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </aside>

    <dialog ref="tokenDialog" class="bg-base-100 m-auto text-base-content w-full max-w-md rounded-[13px] p-0 backdrop:bg-black/40">
      <div v-if="registration" class="space-y-3 p-5">
        <h2 class="text-lg font-semibold">{{ $t('Registration token') }}</h2>
        <p class="text-base-content/70 text-sm">
          {{ $t('Run on the new node. The token is shown only once and expires at :time.', { time: formatTime(registration.expires_at) }) }}
        </p>
        <div class="bg-base-200 flex items-center gap-2 rounded-lg p-2">
          <code class="min-w-0 flex-1 break-all font-mono text-sm">{{ installCommand }}</code>
          <button class="btn btn-text btn-sm btn-square" :aria-label="$t('Copy')" @click="copy(installCommand)">
            <Copy class="size-4" :stroke-width="1.5" />
          </button>
        </div>
        <p v-if="copied" class="text-success text-xs" role="status">{{ $t('Copied.') }}</p>
        <div class="flex justify-end pt-2">
          <button type="button" class="btn btn-primary btn-sm" @click="tokenDialog?.close()">{{ $t('Done') }}</button>
        </div>
      </div>
      <form v-else class="space-y-3 p-5" @submit.prevent="issueToken">
        <h2 class="text-lg font-semibold">{{ $t('Add node') }}</h2>
        <FormField id="node-name" :label="$t('Node name (optional)')" :error="tokenForm.errors.name">
          <input id="node-name" v-model="tokenForm.name" class="input w-full font-mono" :class="{ 'is-invalid': tokenForm.errors.name }" placeholder="ns1.edge.corp" maxlength="100" />
        </FormField>
        <FormField id="node-cluster" :label="$t('Cluster')" :error="tokenForm.errors.cluster_id">
          <select id="node-cluster" v-model="tokenForm.cluster_id" class="select w-full">
            <option value="">{{ $t('No cluster') }}</option>
            <option v-for="cluster in clusters" :key="cluster.id" :value="cluster.id">{{ cluster.name }}</option>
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
