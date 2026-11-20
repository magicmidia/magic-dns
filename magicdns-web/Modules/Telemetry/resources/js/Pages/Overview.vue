<script setup lang="ts">
import { Head, Link, router, usePoll } from '@inertiajs/vue3';
import { LineChart } from 'echarts/charts';
import { GridComponent, LegendScrollComponent, TooltipComponent } from 'echarts/components';
import { use } from 'echarts/core';
import { CanvasRenderer } from 'echarts/renderers';
import { trans } from 'laravel-vue-i18n';
import { Ban, Gauge, Search, ServerCog, ShieldCheck, Siren } from 'lucide-vue-next';
import { computed, ref, watch } from 'vue';
import VChart from 'vue-echarts';
import { readColor } from '@/composables/chartColors';
import { useAuth } from '@/composables/useAuth';
import { isDark } from '@/composables/useTheme';
import AppLayout from '@/Layouts/AppLayout.vue';
import { bareName } from '../telemetryTypes';

use([LineChart, GridComponent, LegendScrollComponent, TooltipComponent, CanvasRenderer]);

interface Bucket {
    t: number;
    total: number;
    cache: number;
    auth: number;
    upstream: number;
    blocked: number;
    errors: number;
    p99_us: number | null;
}

const props = defineProps<{
    allowed: boolean;
    window?: string;
    windows?: string[];
    bucketSeconds?: number;
    kpis?: {
        nodes: { id: string; name: string; status: string; driver: string }[];
        qps: number;
        ipv4: number;
        ipv6: number;
        cache_hit: number | null;
        blocked: number | null;
        incidents: { crit: number; warn: number; info: number };
    };
    series?: Bucket[];
    top?: {
        domains: { qname: string; count: number }[];
        blocked: { qname: string; count: number; matched_rule: string | null }[];
        clients: { client_ip: string; count: number; nxdomain: number }[];
    };
    can?: { filter: boolean };
}>();

const { user } = useAuth();
const reloadOnly = ['window', 'bucketSeconds', 'kpis', 'series', 'top'];
// shortcut: refreshes every 30 s by polling; push KPIs over Reverb if this ever needs to be live.
if (props.allowed) usePoll(30000, { only: reloadOnly });

const setWindow = (window: string) => router.get('/', { window }, { only: reloadOnly, preserveState: true, preserveScroll: true, replace: true });

const online = computed(() => props.kpis?.nodes.filter((n) => n.status === 'online').length ?? 0);
const segment: Record<string, string> = { online: 'bg-success', degraded: 'bg-warning', offline: 'bg-error' };
const familyTotal = computed(() => (props.kpis ? props.kpis.ipv4 + props.kpis.ipv6 : 0));
const share = (part: number) => (familyTotal.value ? Math.round((100 * part) / familyTotal.value) : 0);
const openTotal = computed(() => (props.kpis ? props.kpis.incidents.crit + props.kpis.incidents.warn + props.kpis.incidents.info : 0));
const percent = (value: number | null) => (value === null ? '—' : `${value.toFixed(1)}%`);
const formatQps = (qps: number) => (qps >= 1000 ? `${(qps / 1000).toFixed(1)}k` : qps.toFixed(qps < 10 ? 1 : 0));

const showP99 = ref(false);
const readPalette = () => ({
    total: readColor('--color-primary'),
    cache: readColor('--color-info'),
    auth: readColor('--color-success'),
    upstream: readColor('--color-warning'),
    blocked: readColor('--color-error'),
    errors: readColor('--color-accent'),
    p99: readColor('--color-base-content', 0.6),
    text: readColor('--color-base-content', 0.7),
    grid: readColor('--color-base-content', 0.1),
});
const palette = ref(readPalette());
watch(isDark, () => (palette.value = readPalette()), { flush: 'post' });

const seriesKeys = ['total', 'cache', 'auth', 'upstream', 'blocked', 'errors'] as const;
const seriesLabels: Record<(typeof seriesKeys)[number], string> = {
    total: 'Total QPS',
    cache: 'Cache',
    auth: 'Authoritative',
    upstream: 'Upstream',
    blocked: 'Blocked',
    errors: 'Errors (SERVFAIL/NXDOMAIN)',
};

const option = computed(() => {
    const c = palette.value;
    const step = props.bucketSeconds ?? 60;
    const data = props.series ?? [];
    const lines = seriesKeys.map((key) => ({
        name: trans(seriesLabels[key]),
        type: 'line',
        showSymbol: false,
        smooth: true,
        lineStyle: { width: key === 'total' ? 2 : 1.5 },
        itemStyle: { color: c[key] },
        areaStyle: key === 'total' ? { opacity: 0.08 } : undefined,
        data: data.map((b) => [b.t * 1000, +(b[key] / step).toFixed(2)]),
    }));
    if (showP99.value) {
        lines.push({
            name: trans('p99 latency (ms)'),
            type: 'line',
            showSymbol: false,
            smooth: true,
            lineStyle: { width: 1, type: 'dashed' } as never,
            itemStyle: { color: c.p99 },
            areaStyle: undefined,
            yAxisIndex: 1,
            data: data.map((b) => [b.t * 1000, b.p99_us === null ? null : +(b.p99_us / 1000).toFixed(2)]),
        } as never);
    }

    return {
        animation: false,
        grid: { left: 48, right: showP99.value ? 56 : 16, top: 52, bottom: 28 },
        // Scrollable: one line even on phones (series stay toggleable).
        legend: { type: 'scroll', top: 0, textStyle: { color: c.text }, itemWidth: 14, itemHeight: 8, pageTextStyle: { color: c.text } },
        tooltip: { trigger: 'axis' },
        xAxis: { type: 'time', axisLabel: { color: c.text, hideOverlap: true }, axisLine: { lineStyle: { color: c.grid } } },
        yAxis: [
            { type: 'value', name: 'QPS', nameTextStyle: { color: c.text }, axisLabel: { color: c.text }, splitLine: { lineStyle: { color: c.grid } } },
            { type: 'value', name: 'ms', show: showP99.value, nameTextStyle: { color: c.text }, axisLabel: { color: c.text }, splitLine: { show: false } },
        ],
        series: lines,
    };
});

const blockDomain = (qname: string) => {
    const domain = bareName(qname);
    if (!confirm(trans('Block :domain for all clients (global deny rule)?', { domain }))) return;
    router.post('/filtering/rules', { action: 'deny', match_type: 'exact', pattern: domain, policy_id: null, comment: trans('Blocked from the Overview') }, { preserveScroll: true });
};
const maxCount = (rows: { count: number }[]) => Math.max(1, ...rows.map((r) => r.count));
</script>

<template>
  <Head :title="$t('Overview')" />
  <AppLayout :title="$t('Overview')">
    <div v-if="!allowed" class="card border-base-300 border p-6">
      <h2 class="text-xl font-semibold">{{ $t('Hello, :name', { name: user?.name ?? '' }) }}</h2>
      <p class="text-base-content/60 text-sm">{{ $t('Your role has no access to the cluster metrics.') }}</p>
    </div>

    <div v-else-if="kpis && top" class="space-y-4">
      <section class="grid gap-4 sm:grid-cols-2 xl:grid-cols-4" :aria-label="$t('Key indicators')">
        <div class="card border-base-300 border p-4">
          <p class="text-base-content/60 flex items-center gap-2 text-xs font-medium uppercase tracking-wide"><ServerCog class="size-4" :stroke-width="1.5" /> {{ $t('Cluster health') }}</p>
          <p class="mt-2 text-2xl font-semibold">
            <span class="font-mono">{{ online }} / {{ kpis.nodes.length }}</span> <span class="text-base-content/60 text-sm font-normal">{{ $t('nodes online') }}</span>
          </p>
          <div v-if="kpis.nodes.length" class="mt-3 flex h-2 gap-0.5 overflow-hidden rounded-full" role="img" :aria-label="kpis.nodes.map((n) => `${n.name}: ${$t(`node.${n.status}`)}`).join(', ')">
            <span v-for="node in kpis.nodes" :key="node.id" class="flex-1" :class="segment[node.status] ?? 'bg-base-300'" :title="`${node.name} · ${$t(`node.${node.status}`)}`" />
          </div>
          <p v-else class="text-base-content/60 mt-3 text-xs">{{ $t('No nodes registered yet.') }}</p>
        </div>

        <div class="card border-base-300 border p-4">
          <p class="text-base-content/60 flex items-center gap-2 text-xs font-medium uppercase tracking-wide"><Gauge class="size-4" :stroke-width="1.5" /> {{ $t('Throughput') }}</p>
          <p class="mt-2 text-2xl font-semibold"><span class="font-mono">{{ formatQps(kpis.qps) }}</span> <span class="text-base-content/60 text-sm font-normal">QPS</span></p>
          <p class="text-base-content/60 mt-3 font-mono text-xs">IPv4 {{ share(kpis.ipv4) }}% · IPv6 {{ share(kpis.ipv6) }}% <span class="font-sans">· {{ $t('last minute') }}</span></p>
        </div>

        <div class="card border-base-300 border p-4">
          <p class="text-base-content/60 flex items-center gap-2 text-xs font-medium uppercase tracking-wide"><ShieldCheck class="size-4" :stroke-width="1.5" /> {{ $t('Efficiency & blocking') }}</p>
          <p class="mt-2 text-2xl font-semibold"><span class="font-mono">{{ percent(kpis.cache_hit) }}</span> <span class="text-base-content/60 text-sm font-normal">{{ $t('cache hit') }}</span></p>
          <p class="text-base-content/60 mt-3 text-xs"><span class="font-mono">{{ percent(kpis.blocked) }}</span> {{ $t('blocked') }} · {{ $t('last 5 min') }}</p>
        </div>

        <Link href="/incidents" class="card border-base-300 hover:border-primary/40 border p-4 transition-colors">
          <p class="text-base-content/60 flex items-center gap-2 text-xs font-medium uppercase tracking-wide"><Siren class="size-4" :stroke-width="1.5" /> {{ $t('Active incidents') }}</p>
          <p class="mt-2 text-2xl font-semibold"><span class="font-mono">{{ openTotal }}</span> <span class="text-base-content/60 text-sm font-normal">{{ $t('incidents') }}</span></p>
          <p class="mt-3 flex gap-1">
            <span class="badge badge-soft badge-error badge-sm font-mono">{{ kpis.incidents.crit }} CRIT</span>
            <span class="badge badge-soft badge-warning badge-sm font-mono">{{ kpis.incidents.warn }} WARN</span>
            <span class="badge badge-soft badge-info badge-sm font-mono">{{ kpis.incidents.info }} INFO</span>
          </p>
        </Link>
      </section>

      <section class="card border-base-300 border p-4" :aria-label="$t('Queries over time')">
        <div class="mb-2 flex flex-wrap items-center gap-2">
          <h2 class="text-sm font-semibold">{{ $t('Queries per second') }}</h2>
          <label class="text-base-content/70 ml-auto flex items-center gap-2 text-xs">
            <input v-model="showP99" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('p99 latency') }}
          </label>
          <div class="join" role="group" :aria-label="$t('Time window')">
            <button
              v-for="w in windows"
              :key="w"
              class="btn btn-sm join-item font-mono"
              :class="w === window ? 'btn-primary' : 'btn-outline'"
              :aria-pressed="w === window"
              @click="setWindow(w)"
            >
              {{ w }}
            </button>
          </div>
        </div>
        <div class="h-72">
          <VChart class="size-full" :option="option" autoresize :aria-label="$t('Queries per second')" />
        </div>
      </section>

      <section class="grid gap-4 lg:grid-cols-3">
        <div class="card border-base-300 border p-4">
          <h2 class="mb-3 text-sm font-semibold">{{ $t('Top 10 domains') }}</h2>
          <ol class="space-y-1.5">
            <li v-for="row in top.domains" :key="row.qname" class="group flex items-center gap-2 text-sm">
              <div class="min-w-0 flex-1">
                <p class="truncate font-mono text-xs" :title="row.qname">{{ bareName(row.qname) }}</p>
                <div class="bg-base-200 mt-0.5 h-1 rounded-full"><div class="bg-primary/60 h-1 rounded-full" :style="{ width: `${(100 * row.count) / maxCount(top.domains)}%` }" /></div>
              </div>
              <span class="text-base-content/60 font-mono text-xs">{{ row.count.toLocaleString() }}</span>
              <Link :href="`/logs?domain=${encodeURIComponent(bareName(row.qname))}`" class="btn btn-text btn-xs btn-square" :aria-label="$t('Inspect :domain', { domain: bareName(row.qname) })">
                <Search class="size-3.5" :stroke-width="1.5" />
              </Link>
              <button v-if="can?.filter" class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Block :domain', { domain: bareName(row.qname) })" @click="blockDomain(row.qname)">
                <Ban class="size-3.5" :stroke-width="1.5" />
              </button>
            </li>
            <li v-if="!top.domains.length" class="text-base-content/60 text-sm">{{ $t('No queries in this window.') }}</li>
          </ol>
        </div>

        <div class="card border-base-300 border p-4">
          <h2 class="mb-3 text-sm font-semibold">{{ $t('Top 10 blocked domains') }}</h2>
          <ol class="space-y-1.5">
            <li v-for="row in top.blocked" :key="row.qname" class="flex items-center gap-2 text-sm">
              <div class="min-w-0 flex-1">
                <p class="truncate font-mono text-xs" :title="row.qname">{{ bareName(row.qname) }}</p>
                <p class="text-base-content/60 truncate font-mono text-[11px]">{{ row.matched_rule ?? '—' }}</p>
              </div>
              <span class="text-base-content/60 font-mono text-xs">{{ row.count.toLocaleString() }}</span>
              <Link :href="`/logs?domain=${encodeURIComponent(bareName(row.qname))}&source=blocked`" class="btn btn-text btn-xs btn-square" :aria-label="$t('Inspect :domain', { domain: bareName(row.qname) })">
                <Search class="size-3.5" :stroke-width="1.5" />
              </Link>
            </li>
            <li v-if="!top.blocked.length" class="text-base-content/60 text-sm">{{ $t('Nothing blocked in this window.') }}</li>
          </ol>
        </div>

        <div class="card border-base-300 border p-4">
          <h2 class="mb-3 text-sm font-semibold">{{ $t('Top 10 clients') }}</h2>
          <ol class="space-y-1.5">
            <li v-for="row in top.clients" :key="row.client_ip" class="flex items-center gap-2 text-sm">
              <div class="min-w-0 flex-1">
                <p class="flex items-center gap-1 truncate font-mono text-xs">
                  {{ row.client_ip }}
                  <span v-if="row.nxdomain / row.count >= 0.5" class="badge badge-soft badge-warning badge-xs" :title="$t('Most answers are NXDOMAIN')">NXDOMAIN {{ Math.round((100 * row.nxdomain) / row.count) }}%</span>
                </p>
              </div>
              <span class="text-base-content/60 font-mono text-xs">{{ row.count.toLocaleString() }}</span>
              <Link :href="`/logs?client=${encodeURIComponent(row.client_ip)}`" class="btn btn-text btn-xs btn-square" :aria-label="$t('Inspect :client', { client: row.client_ip })">
                <Search class="size-3.5" :stroke-width="1.5" />
              </Link>
            </li>
            <li v-if="!top.clients.length" class="text-base-content/60 text-sm">{{ $t('No clients in this window.') }}</li>
          </ol>
        </div>
      </section>
    </div>
  </AppLayout>
</template>
