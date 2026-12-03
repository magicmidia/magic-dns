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
import DeltaBadge from '@/Components/DeltaBadge.vue';
import { readColor } from '@/composables/chartColors';
import { useAuth } from '@/composables/useAuth';
import { useOverviewChannel } from '@/composables/useOverviewChannel';
import { isDark } from '@/composables/useTheme';
import AppLayout from '@/Layouts/AppLayout.vue';
import DashboardBlocks, { type Dashboard } from '../Components/DashboardBlocks.vue';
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
        /** % change vs. the same window 24 h earlier (C17); null = no baseline. */
        delta: Record<'nodes' | 'qps' | 'cache_hit' | 'blocked' | 'incidents', number | null>;
    };
    series?: Bucket[];
    top?: {
        domains: { qname: string; count: number }[];
        blocked: { qname: string; count: number; matched_rule: string | null }[];
        clients: { client_ip: string; count: number; nxdomain: number }[];
    };
    can?: { filter: boolean };
    /** M-DASH blocks of the period (`?period=24h|7d|30d`, docs/16 C33). */
    dashboard?: Dashboard;
}>();

const { user } = useAuth();
const reloadOnly = ['window', 'bucketSeconds', 'kpis', 'series', 'top'];

// Live (D3): KPIs and the QPS series advance with the Overview channel's ticks (≤ 1 render/s, paused in hidden
// tabs); without Reverb the page reloads its props every 15 s. Top lists and the other series follow the reloads,
// which keep running every 60 s while live.
const { tick, connected } = useOverviewChannel();
const fastPoll = usePoll(15000, { only: reloadOnly }, { autoStart: false });
const slowPoll = usePoll(60000, { only: reloadOnly }, { autoStart: false });
watch(
    connected,
    (live) => {
        if (!props.allowed) return;
        (live ? fastPoll : slowPoll).stop();
        (live ? slowPoll : fastPoll).start();
    },
    { immediate: true },
);

interface LivePoint { t: number; qps: number; blocked: number | null; errors: number }
const liveTail = ref<LivePoint[]>([]);
watch(() => props.series, () => (liveTail.value = []));
watch(tick, (value) => {
    if (!value) return;
    // Tick = last 10 s: blocked is a percentage, errors a 10 s count; the chart plots per second. cache_hit is a share
    // of recursive queries only, so the cache line waits for the next reload.
    const perSecond = (pct: number | null) => (pct === null ? null : +((value.qps * pct) / 100).toFixed(2));
    const point = { t: value.t * 1000, qps: value.qps, blocked: perSecond(value.blocked), errors: +(value.errors / 10).toFixed(2) };
    liveTail.value = [...liveTail.value, point].slice(-900);
});

const live = computed(() => {
    const k = props.kpis;
    const value = tick.value;
    if (!k || !value) return k ? { qps: k.qps, cache_hit: k.cache_hit, blocked: k.blocked } : null;
    return {
        qps: value.qps,
        cache_hit: value.cache_hit ?? k.cache_hit,
        blocked: value.blocked ?? k.blocked,
    };
});

const setWindow = (window: string) => router.get('/', { window, period: props.dashboard?.period }, { only: reloadOnly, preserveState: true, preserveScroll: true, replace: true });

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
    const lastBucket = data.length ? data[data.length - 1].t * 1000 : 0;
    const tail = liveTail.value.filter((p) => p.t > lastBucket);
    const tailValue: Partial<Record<(typeof seriesKeys)[number], (p: LivePoint) => number | null>> = {
        total: (p) => p.qps,
        blocked: (p) => p.blocked,
        errors: (p) => p.errors,
    };
    const lines = seriesKeys.map((key) => ({
        name: trans(seriesLabels[key]),
        type: 'line',
        showSymbol: false,
        smooth: true,
        lineStyle: { width: key === 'total' ? 2 : 1.5 },
        itemStyle: { color: c[key] },
        areaStyle: key === 'total' ? { opacity: 0.08 } : undefined,
        data: [
            ...data.map((b) => [b.t * 1000, +(b[key] / step).toFixed(2)]),
            ...(tailValue[key] ? tail.map((p) => [p.t, tailValue[key]!(p)]) : []),
        ],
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
          <p class="text-base-content/60 flex items-center gap-2 text-xs font-medium uppercase tracking-wide"><ServerCog class="size-4" :stroke-width="1.5" /> {{ $t('Cluster health') }} <DeltaBadge class="ml-auto" :value="kpis.delta.nodes" better="up" /></p>
          <p class="mt-2 text-2xl font-semibold">
            <span class="font-mono">{{ online }} / {{ kpis.nodes.length }}</span> <span class="text-base-content/60 text-sm font-normal">{{ $t('nodes online') }}</span>
          </p>
          <div v-if="kpis.nodes.length" class="mt-3 flex h-2 gap-0.5 overflow-hidden rounded-full" role="img" :aria-label="kpis.nodes.map((n) => `${n.name}: ${$t(`node.${n.status}`)}`).join(', ')">
            <span v-for="node in kpis.nodes" :key="node.id" class="flex-1" :class="segment[node.status] ?? 'bg-base-300'" :title="`${node.name} · ${$t(`node.${node.status}`)}`" />
          </div>
          <p v-else class="text-base-content/60 mt-3 text-xs">{{ $t('No nodes registered yet.') }}</p>
        </div>

        <div class="card border-base-300 border p-4">
          <p class="text-base-content/60 flex items-center gap-2 text-xs font-medium uppercase tracking-wide"><Gauge class="size-4" :stroke-width="1.5" /> {{ $t('Throughput') }} <DeltaBadge class="ml-auto" :value="kpis.delta.qps" better="neutral" /></p>
          <p class="mt-2 text-2xl font-semibold"><span class="font-mono">{{ formatQps(live?.qps ?? kpis.qps) }}</span> <span class="text-base-content/60 text-sm font-normal">QPS</span></p>
          <p class="text-base-content/60 mt-3 font-mono text-xs">IPv4 {{ share(kpis.ipv4) }}% · IPv6 {{ share(kpis.ipv6) }}% <span class="font-sans">· {{ $t('last minute') }}</span></p>
        </div>

        <div class="card border-base-300 border p-4">
          <p class="text-base-content/60 flex items-center gap-2 text-xs font-medium uppercase tracking-wide"><ShieldCheck class="size-4" :stroke-width="1.5" /> {{ $t('Efficiency & blocking') }} <DeltaBadge class="ml-auto" :value="kpis.delta.cache_hit" better="up" /></p>
          <p class="mt-2 text-2xl font-semibold"><span class="font-mono">{{ percent(live?.cache_hit ?? null) }}</span> <span class="text-base-content/60 text-sm font-normal">{{ $t('cache hit') }}</span></p>
          <p class="text-base-content/60 mt-3 flex items-center gap-1 text-xs"><span class="font-mono">{{ percent(live?.blocked ?? null) }}</span> {{ $t('blocked') }} · {{ tick ? $t('live') : $t('last 5 min') }} <DeltaBadge class="ml-auto" :value="kpis.delta.blocked" better="neutral" /></p>
        </div>

        <Link href="/incidents" class="card border-base-300 hover:border-primary/40 border p-4 transition-colors">
          <p class="text-base-content/60 flex items-center gap-2 text-xs font-medium uppercase tracking-wide"><Siren class="size-4" :stroke-width="1.5" /> {{ $t('Active incidents') }} <DeltaBadge class="ml-auto" :value="kpis.delta.incidents" better="down" /></p>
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
          <span v-if="connected" class="text-success flex items-center gap-1 text-xs" role="status">
            <span class="bg-success size-1.5 rounded-full motion-safe:animate-pulse" aria-hidden="true" /> {{ $t('Live') }}
          </span>
          <span v-else class="text-base-content/50 text-xs" role="status" :title="$t('Real-time updates are unavailable; the page reloads its data every 15 s.')">{{ $t('Updating every 15 s') }}</span>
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

      <DashboardBlocks v-if="dashboard" :dashboard="dashboard" :window="window" />
    </div>
  </AppLayout>
</template>
