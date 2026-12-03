<script setup lang="ts">
import { Link, router } from '@inertiajs/vue3';
import { BarChart } from 'echarts/charts';
import { GridComponent, LegendComponent, TooltipComponent } from 'echarts/components';
import { use } from 'echarts/core';
import { CanvasRenderer } from 'echarts/renderers';
import { trans } from 'laravel-vue-i18n';
import { CalendarClock, CircleCheck, History, Search, ShieldAlert, TriangleAlert } from 'lucide-vue-next';
import { computed, ref, watch } from 'vue';
import VChart from 'vue-echarts';
import DeltaBadge from '@/Components/DeltaBadge.vue';
import PageTabs from '@/Components/PageTabs.vue';
import { readColor } from '@/composables/chartColors';
import type { DeltaSense } from '@/composables/liveMetrics';
import { isDark } from '@/composables/useTheme';
import { formatLatency, relativeTime, severityBadge } from '../telemetryTypes';

use([BarChart, GridComponent, LegendComponent, TooltipComponent, CanvasRenderer]);

type Kpi = { value: number | null; delta: number | null; series: (number | null)[] };
export interface Dashboard {
    period: string;
    periods: string[];
    status: { state: 'normal' | 'degraded'; reasons: string[]; nodes_down: number; critical_incidents: number };
    facts: { zones: number; records: number; servers: number; version: string };
    kpis: Record<'queries' | 'qps' | 'blocked_percent' | 'cache_hit_percent' | 'error_percent' | 'latency_p95_us', Kpi>;
    volume: { t: number; answered: number; blocked: number }[];
    topology: { id: string | null; name: string | null; nodes: { id: string; name: string; role: string | null; status: string }[] }[];
    servers: { id: string; name: string; status: string; qps: number | null; latency_p99_us: number | null; lag_ms: number | null }[];
    zones: { synced: number; pending: number; failed: number; unassigned: number };
    expirations: { kind: string; name: string; due_at: string; days: number; link: string }[];
    distributions: Record<'rcode' | 'protocol' | 'qtype', Record<string, number>>;
    security: { rrl_limited: number; refused: number; bogus: number; logins_refused: number };
    attention: { incidents: { id: string; title: string; severity: string; created_at: string }[]; pending_approvals: number };
    changes: { description: string; subject_type: string | null; subject_id: string | null; causer: string | null; created_at: string }[];
    top: Record<'names' | 'clients' | 'blocked', { value: string; count: number }[]>;
}

const props = defineProps<{ dashboard: Dashboard; window?: string }>();
const d = computed(() => props.dashboard);

const setPeriod = (period: string) => router.get('/', { window: props.window, period }, { only: ['dashboard'], preserveState: true, preserveScroll: true, replace: true });

const periodLabels: Record<string, string> = { '24h': '24 h', '7d': '7 d', '30d': '30 d' };
const reasonText = computed(() =>
    d.value.status.reasons.map((r) =>
        r === 'nodes_down'
            ? trans(':count servers offline or degraded', { count: String(d.value.status.nodes_down) })
            : trans(':count critical incidents open', { count: String(d.value.status.critical_incidents) }),
    ),
);

// ---- KPIs with sparkline ----
const kpiCards: { key: keyof Dashboard['kpis']; label: string; better: DeltaSense; format: (v: number) => string }[] = [
    { key: 'queries', label: 'Queries', better: 'neutral', format: (v) => v.toLocaleString() },
    { key: 'qps', label: 'Average QPS', better: 'neutral', format: (v) => v.toLocaleString(undefined, { maximumFractionDigits: 1 }) },
    { key: 'blocked_percent', label: 'Blocked', better: 'neutral', format: (v) => `${v.toFixed(1)}%` },
    { key: 'cache_hit_percent', label: 'Cache hit', better: 'up', format: (v) => `${v.toFixed(1)}%` },
    { key: 'error_percent', label: 'Errors', better: 'down', format: (v) => `${v.toFixed(2)}%` },
    { key: 'latency_p95_us', label: 'Latency p95', better: 'down', format: (v) => formatLatency(v) },
];
const sparkline = (series: (number | null)[]) => {
    const values = series.map((v) => v ?? 0);
    if (values.length < 2) return '';
    const max = Math.max(...values, 1e-9);
    const min = Math.min(...values);
    return values.map((v, i) => `${((i / (values.length - 1)) * 100).toFixed(1)},${(28 - ((v - min) / (max - min || 1)) * 26).toFixed(1)}`).join(' ');
};

// ---- Volume chart (answered × blocked) ----
const readPalette = () => ({ answered: readColor('--color-primary'), blocked: readColor('--color-error'), text: readColor('--color-base-content', 0.7), grid: readColor('--color-base-content', 0.1) });
const palette = ref(readPalette());
watch(isDark, () => (palette.value = readPalette()), { flush: 'post' });
const volumeOption = computed(() => {
    const c = palette.value;
    const bar = (key: 'answered' | 'blocked', name: string) => ({
        name: trans(name),
        type: 'bar',
        stack: 'volume',
        itemStyle: { color: c[key] },
        data: d.value.volume.map((p) => [p.t * 1000, p[key]]),
    });
    return {
        animation: false,
        grid: { left: 56, right: 16, top: 32, bottom: 28 },
        legend: { top: 0, textStyle: { color: c.text }, itemWidth: 14, itemHeight: 8 },
        tooltip: { trigger: 'axis' },
        xAxis: { type: 'time', axisLabel: { color: c.text, hideOverlap: true }, axisLine: { lineStyle: { color: c.grid } } },
        yAxis: { type: 'value', axisLabel: { color: c.text }, splitLine: { lineStyle: { color: c.grid } } },
        series: [bar('answered', 'Answered'), bar('blocked', 'Blocked')],
    };
});
const hasVolume = computed(() => d.value.volume.some((p) => p.answered || p.blocked));

// ---- Zone states (donut) ----
const zoneParts = computed(() => {
    const parts = [
        { key: 'synced', label: 'In sync', value: d.value.zones.synced, stroke: 'stroke-success', dot: 'bg-success' },
        { key: 'pending', label: 'Pending', value: d.value.zones.pending, stroke: 'stroke-warning', dot: 'bg-warning' },
        { key: 'failed', label: 'Failed', value: d.value.zones.failed, stroke: 'stroke-error', dot: 'bg-error' },
        { key: 'unassigned', label: 'No server', value: d.value.zones.unassigned, stroke: 'stroke-base-content/20', dot: 'bg-base-content/20' },
    ];
    const total = parts.reduce((a, p) => a + p.value, 0);
    let offset = 0;
    return {
        total,
        parts: parts.map((p) => {
            const length = total ? (100 * p.value) / total : 0;
            const arc = { ...p, dash: `${length} ${100 - length}`, offset: 25 - offset };
            offset += length;
            return arc;
        }),
    };
});

// ---- Lists ----
const statusDot: Record<string, string> = { online: 'bg-success', degraded: 'bg-warning', offline: 'bg-error', isolated: 'bg-base-content/40', maintenance: 'bg-info' };
const expiryLabels: Record<string, string> = { tsig: 'TSIG key', zsk: 'DNSSEC ZSK', ksk: 'DNSSEC KSK', certificate: 'TLS certificate', token: 'API token' };
const due = (days: number) => (days < 0 ? trans('overdue :n d', { n: String(-days) }) : days === 0 ? trans('today') : trans('in :n d', { n: String(days) }));
const distributionLabels: Record<keyof Dashboard['distributions'], string> = { rcode: 'RCODE', protocol: 'Transport', qtype: 'Type' };
const distribution = (values: Record<string, number>) => {
    const entries = Object.entries(values).slice(0, 6);
    const total = Object.values(values).reduce((a, b) => a + b, 0);
    return entries.map(([value, count]) => ({ value, count, share: total ? (100 * count) / total : 0 }));
};
const securityItems = computed(() => [
    { label: 'Rate-limited (RRL)', value: d.value.security.rrl_limited, hint: 'since the nodes started' },
    { label: 'REFUSED', value: d.value.security.refused },
    { label: 'DNSSEC bogus', value: d.value.security.bogus },
    { label: 'Refused logins', value: d.value.security.logins_refused },
]);
const topTabs = [
    { key: 'names', label: 'Names' },
    { key: 'clients', label: 'Clients' },
    { key: 'blocked', label: 'Blocked' },
];
const topTab = ref('names');
const topRows = computed(() => d.value.top[topTab.value as keyof Dashboard['top']] ?? []);
const topMax = computed(() => Math.max(1, ...topRows.value.map((r) => r.count)));
const topLink = (value: string) =>
    topTab.value === 'clients' ? `/logs?client=${encodeURIComponent(value)}` : `/logs?domain=${encodeURIComponent(value.replace(/\.$/, ''))}${topTab.value === 'blocked' ? '&source=blocked' : ''}`;
</script>

<template>
  <div class="space-y-4">
    <section
      class="alert alert-soft flex flex-wrap items-center gap-x-4 gap-y-2"
      :class="d.status.state === 'normal' ? 'alert-success' : 'alert-warning'"
      role="status"
      :aria-label="$t('General status')"
    >
      <span class="flex items-center gap-2 font-medium">
        <component :is="d.status.state === 'normal' ? CircleCheck : TriangleAlert" class="size-5" :stroke-width="1.5" aria-hidden="true" />
        {{ d.status.state === 'normal' ? $t('All systems normal') : reasonText.join(' · ') }}
      </span>
      <dl class="flex flex-wrap gap-x-4 gap-y-1 text-sm">
        <div class="flex gap-1"><dt class="opacity-70">{{ $t('Zones') }}</dt><dd class="font-mono">{{ d.facts.zones.toLocaleString() }}</dd></div>
        <div class="flex gap-1"><dt class="opacity-70">{{ $t('Records') }}</dt><dd class="font-mono">{{ d.facts.records.toLocaleString() }}</dd></div>
        <div class="flex gap-1"><dt class="opacity-70">{{ $t('Servers') }}</dt><dd class="font-mono">{{ d.facts.servers }}</dd></div>
        <div class="flex gap-1"><dt class="opacity-70">{{ $t('Version') }}</dt><dd class="font-mono">{{ d.facts.version }}</dd></div>
      </dl>
      <div class="join ml-auto" role="group" :aria-label="$t('Period')">
        <button
          v-for="p in d.periods"
          :key="p"
          type="button"
          class="btn btn-sm join-item font-mono"
          :class="p === d.period ? 'btn-primary' : 'btn-outline'"
          :aria-pressed="p === d.period"
          @click="setPeriod(p)"
        >
          {{ periodLabels[p] ?? p }}
        </button>
      </div>
    </section>

    <section class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-6" :aria-label="$t('Indicators of the period')">
      <div v-for="card in kpiCards" :key="card.key" class="card border-base-300 border p-4">
        <p class="text-base-content/60 flex items-center gap-2 text-xs font-medium uppercase tracking-wide">
          {{ $t(card.label) }} <DeltaBadge class="ml-auto" :value="d.kpis[card.key].delta" :better="card.better" label="Change vs. previous period" />
        </p>
        <p class="mt-2 font-mono text-2xl font-semibold">{{ d.kpis[card.key].value === null ? '—' : card.format(d.kpis[card.key].value!) }}</p>
        <svg v-if="sparkline(d.kpis[card.key].series)" class="text-primary mt-2 h-7 w-full" viewBox="0 0 100 30" preserveAspectRatio="none" aria-hidden="true">
          <polyline :points="sparkline(d.kpis[card.key].series)" fill="none" stroke="currentColor" stroke-width="1.5" vector-effect="non-scaling-stroke" />
        </svg>
      </div>
    </section>

    <section class="grid gap-4 xl:grid-cols-3">
      <div class="card border-base-300 border p-4 xl:col-span-2" :aria-label="$t('Query volume')">
        <h2 class="mb-2 text-sm font-semibold">{{ $t('Answered × blocked') }}</h2>
        <div v-if="hasVolume" class="h-64"><VChart class="size-full" :option="volumeOption" autoresize :aria-label="$t('Answered × blocked')" /></div>
        <p v-else class="text-base-content/60 py-16 text-center text-sm">{{ $t('No queries in this period.') }}</p>
      </div>

      <div class="card border-base-300 border p-4">
        <div class="mb-3 flex items-center gap-2">
          <h2 class="text-sm font-semibold">{{ $t('Replication topology') }}</h2>
          <Link href="/topology" class="link link-hover ml-auto text-xs">{{ $t('Open') }}</Link>
        </div>
        <ul v-if="d.topology.length" class="space-y-3">
          <li v-for="cluster in d.topology" :key="cluster.id ?? 'none'">
            <p class="text-base-content/60 mb-1 text-xs">{{ cluster.name ?? $t('No cluster') }}</p>
            <ul class="flex flex-wrap gap-1.5">
              <li v-for="node in cluster.nodes" :key="node.id">
                <Link :href="`/nodes/${node.id}`" class="badge badge-outline gap-1.5 font-mono" :title="`${node.name} · ${$t(`node.${node.status}`)}`">
                  <span class="size-1.5 rounded-full" :class="statusDot[node.status] ?? 'bg-base-300'" aria-hidden="true" />
                  {{ node.name }}
                  <span v-if="node.role" class="text-base-content/60 font-sans text-[10px] uppercase">{{ node.role }}</span>
                </Link>
              </li>
            </ul>
          </li>
        </ul>
        <p v-else class="text-base-content/60 text-sm">{{ $t('No nodes registered yet.') }}</p>
      </div>
    </section>

    <section class="grid gap-4 xl:grid-cols-3">
      <div class="card border-base-300 border p-4 xl:col-span-2">
        <h2 class="mb-2 text-sm font-semibold">{{ $t('Server health') }}</h2>
        <div v-if="d.servers.length" class="overflow-x-auto">
          <table class="table-sm table">
            <thead>
              <tr><th>{{ $t('Server') }}</th><th>{{ $t('Status') }}</th><th class="text-right">QPS</th><th class="text-right">{{ $t('Latency p99') }}</th><th class="text-right">{{ $t('Sync lag') }}</th></tr>
            </thead>
            <tbody>
              <tr v-for="s in d.servers" :key="s.id">
                <td><Link :href="`/nodes/${s.id}`" class="link link-hover font-mono text-xs">{{ s.name }}</Link></td>
                <td>
                  <span class="flex items-center gap-1.5 text-xs"><span class="size-2 rounded-full" :class="statusDot[s.status] ?? 'bg-base-300'" aria-hidden="true" /> {{ $t(`node.${s.status}`) }}</span>
                </td>
                <td class="text-right font-mono text-xs">{{ s.qps ?? '—' }}</td>
                <td class="text-right font-mono text-xs">{{ s.latency_p99_us === null ? '—' : formatLatency(s.latency_p99_us) }}</td>
                <td class="text-right font-mono text-xs" :class="{ 'text-warning': (s.lag_ms ?? 0) > 60000 }">{{ s.lag_ms === null ? '—' : `${(s.lag_ms / 1000).toFixed(1)} s` }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="text-base-content/60 text-sm">{{ $t('No nodes registered yet.') }}</p>
      </div>

      <div class="card border-base-300 border p-4">
        <h2 class="mb-3 text-sm font-semibold">{{ $t('Zone status') }}</h2>
        <div class="flex items-center gap-4">
          <svg class="size-28 shrink-0" viewBox="0 0 42 42" role="img" :aria-label="zoneParts.parts.map((p) => `${$t(p.label)}: ${p.value}`).join(', ')">
            <circle cx="21" cy="21" r="15.915" fill="none" class="stroke-base-200" stroke-width="5" />
            <template v-for="p in zoneParts.parts" :key="p.key">
              <circle v-if="p.value" cx="21" cy="21" r="15.915" fill="none" :class="p.stroke" stroke-width="5" :stroke-dasharray="p.dash" :stroke-dashoffset="p.offset" />
            </template>
            <text x="21" y="22.5" text-anchor="middle" class="fill-base-content font-mono text-[7px] font-semibold">{{ zoneParts.total }}</text>
          </svg>
          <ul class="space-y-1 text-sm">
            <li v-for="p in zoneParts.parts" :key="p.key" class="flex items-center gap-2">
              <span class="size-2 rounded-full" :class="p.dot" aria-hidden="true" /> {{ $t(p.label) }} <span class="font-mono">{{ p.value }}</span>
            </li>
          </ul>
        </div>
        <Link href="/zones" class="link link-hover mt-3 text-xs">{{ $t('Open zones') }}</Link>
      </div>
    </section>

    <section class="grid gap-4 lg:grid-cols-2 xl:grid-cols-3">
      <div class="card border-base-300 border p-4">
        <h2 class="mb-3 flex items-center gap-2 text-sm font-semibold"><CalendarClock class="size-4" :stroke-width="1.5" /> {{ $t('Expirations') }}</h2>
        <ul v-if="d.expirations.length" class="space-y-1.5">
          <li v-for="e in d.expirations" :key="`${e.kind}-${e.name}`" class="flex items-center gap-2 text-sm">
            <div class="min-w-0 flex-1">
              <Link :href="e.link" class="link link-hover block truncate font-mono text-xs">{{ e.name }}</Link>
              <span class="text-base-content/60 text-xs">{{ $t(expiryLabels[e.kind] ?? e.kind) }}</span>
            </div>
            <span class="badge badge-soft badge-sm font-mono" :class="e.days < 0 ? 'badge-error' : e.days <= 7 ? 'badge-warning' : ''">{{ due(e.days) }}</span>
          </li>
        </ul>
        <p v-else class="text-base-content/60 text-sm">{{ $t('Nothing expires in the next 30 days.') }}</p>
      </div>

      <div class="card border-base-300 border p-4">
        <h2 class="mb-3 flex items-center gap-2 text-sm font-semibold"><TriangleAlert class="size-4" :stroke-width="1.5" /> {{ $t('Attention needed') }}</h2>
        <ul class="space-y-1.5">
          <li v-for="i in d.attention.incidents" :key="i.id" class="flex items-center gap-2 text-sm">
            <span class="badge badge-sm font-mono uppercase" :class="severityBadge[i.severity]">{{ i.severity }}</span>
            <Link :href="`/incidents?selected=${i.id}`" class="link link-hover min-w-0 flex-1 truncate">{{ i.title }}</Link>
            <span class="text-base-content/60 shrink-0 text-xs">{{ relativeTime(i.created_at) }}</span>
          </li>
          <li v-if="d.attention.pending_approvals" class="flex items-center gap-2 text-sm">
            <span class="badge badge-soft badge-warning badge-sm font-mono">{{ d.attention.pending_approvals }}</span>
            <Link href="/zones" class="link link-hover">{{ $t('zone changes awaiting approval') }}</Link>
          </li>
          <li v-if="!d.attention.incidents.length && !d.attention.pending_approvals" class="text-base-content/60 text-sm">{{ $t('Nothing pending. All quiet.') }}</li>
        </ul>
      </div>

      <div class="card border-base-300 border p-4">
        <h2 class="mb-3 flex items-center gap-2 text-sm font-semibold"><ShieldAlert class="size-4" :stroke-width="1.5" /> {{ $t('Security') }}</h2>
        <dl class="grid grid-cols-2 gap-3">
          <div v-for="item in securityItems" :key="item.label" class="bg-base-200/60 rounded-lg p-2">
            <dt class="text-base-content/60 text-xs">{{ $t(item.label) }}</dt>
            <dd class="font-mono text-lg font-semibold">{{ item.value.toLocaleString() }}</dd>
            <dd v-if="item.hint" class="text-base-content/50 text-[11px]">{{ $t(item.hint) }}</dd>
          </div>
        </dl>
      </div>
    </section>

    <section class="grid gap-4 lg:grid-cols-3" :aria-label="$t('Distributions')">
      <div v-for="(label, key) in distributionLabels" :key="key" class="card border-base-300 border p-4">
        <h2 class="mb-3 text-sm font-semibold">{{ $t(label) }}</h2>
        <ul v-if="distribution(d.distributions[key]).length" class="space-y-1.5">
          <li v-for="row in distribution(d.distributions[key])" :key="row.value" class="text-xs">
            <div class="flex justify-between font-mono"><span class="uppercase">{{ row.value }}</span><span class="text-base-content/60">{{ row.share.toFixed(1) }}%</span></div>
            <div class="bg-base-200 mt-0.5 h-1 rounded-full"><div class="bg-primary/60 h-1 rounded-full" :style="{ width: `${row.share}%` }" /></div>
          </li>
        </ul>
        <p v-else class="text-base-content/60 text-sm">{{ $t('No queries in this period.') }}</p>
      </div>
    </section>

    <section class="grid gap-4 xl:grid-cols-2">
      <div class="card border-base-300 border p-4">
        <h2 class="mb-2 text-sm font-semibold">{{ $t('Most queried') }}</h2>
        <PageTabs v-model="topTab" :tabs="topTabs" :label="$t('Most queried')" />
        <ol :id="`panel-${topTab}`" role="tabpanel" :aria-labelledby="`tab-${topTab}`" class="space-y-1.5">
          <li v-for="row in topRows" :key="row.value" class="flex items-center gap-2 text-sm">
            <div class="min-w-0 flex-1">
              <p class="truncate font-mono text-xs" :title="row.value">{{ row.value }}</p>
              <div class="bg-base-200 mt-0.5 h-1 rounded-full"><div class="h-1 rounded-full" :class="topTab === 'blocked' ? 'bg-error/60' : 'bg-primary/60'" :style="{ width: `${(100 * row.count) / topMax}%` }" /></div>
            </div>
            <span class="text-base-content/60 font-mono text-xs">{{ row.count.toLocaleString() }}</span>
            <Link :href="topLink(row.value)" class="btn btn-text btn-xs btn-square" :aria-label="$t('Inspect :domain', { domain: row.value })"><Search class="size-3.5" :stroke-width="1.5" /></Link>
          </li>
          <li v-if="!topRows.length" class="text-base-content/60 text-sm">{{ $t('No queries in this period.') }}</li>
        </ol>
      </div>

      <div class="card border-base-300 border p-4">
        <div class="mb-3 flex items-center gap-2">
          <h2 class="flex items-center gap-2 text-sm font-semibold"><History class="size-4" :stroke-width="1.5" /> {{ $t('Recent changes') }}</h2>
          <Link href="/audit" class="link link-hover ml-auto text-xs">{{ $t('Audit') }}</Link>
        </div>
        <ul v-if="d.changes.length" class="divide-base-300 divide-y">
          <li v-for="(c, i) in d.changes" :key="i" class="flex items-center gap-2 py-1.5 text-sm">
            <span class="min-w-0 flex-1 truncate">
              <span class="font-medium">{{ c.causer ?? $t('System') }}</span> · {{ c.description }}
              <span v-if="c.subject_type" class="text-base-content/60 font-mono text-xs">{{ c.subject_type }}</span>
            </span>
            <span class="text-base-content/60 shrink-0 text-xs">{{ relativeTime(c.created_at) }}</span>
          </li>
        </ul>
        <p v-else class="text-base-content/60 text-sm">{{ $t('No changes recorded yet.') }}</p>
      </div>
    </section>
  </div>
</template>
