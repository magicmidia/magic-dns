<script setup lang="ts">
import { Head, router } from '@inertiajs/vue3';
import { useClipboard } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { Ban, ChevronDown, Copy, Download, Filter, History, Radio, RotateCcw, ShieldCheck, SlidersHorizontal } from 'lucide-vue-next';
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue';
import VirtualList from '@/Components/VirtualList.vue';
import LogsTabs from '@/Components/LogsTabs.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import { bareName, edeNames, formatClock, formatLatency, type QueryLogRow } from '../telemetryTypes';

type Filters = Partial<Record<'domain' | 'client' | 'node' | 'qtype' | 'rcode' | 'source' | 'protocol' | 'from' | 'to' | 'log_only', string>>;

const props = defineProps<{
    filters: Filters;
    filterErrors: Record<string, string>;
    rows: QueryLogRow[];
    nextCursor: string | null;
    nodes: { id: string; name: string }[];
    sources: string[];
    protocols: string[];
    channel: string;
    can: { filter: boolean };
}>();

const qtypes = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'PTR', 'SRV', 'CAA', 'HTTPS', 'SVCB', 'ANY'];
const rcodes = ['NOERROR', 'NXDOMAIN', 'SERVFAIL', 'REFUSED', 'FORMERR', 'NOTIMP'];
const MAX_ROWS = 5000;

// datetime-local works in local time; the server takes ISO-8601 (UTC).
const toLocalInput = (iso?: string) => (iso ? new Date(new Date(iso).getTime() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16) : '');
const form = reactive({ ...props.filters, from: toLocalInput(props.filters.from), to: toLocalInput(props.filters.to) });
const query = (): Filters =>
    Object.fromEntries(
        Object.entries({ ...form, from: form.from ? new Date(form.from).toISOString() : '', to: form.to ? new Date(form.to).toISOString() : '' }).filter(([, v]) => v),
    );
const apply = () => router.get('/logs', query(), { preserveScroll: true });
// Below sm only the domain search shows; the other filters fold behind a toggle (count = filters in use).
const moreFilters = computed(() => Object.entries(props.filters).filter(([key, value]) => key !== 'domain' && value).length);
const filtersOpen = ref(false);
const clear = () => router.get('/logs');
// The applied filters (props), not the unsent form.
const exportUrl = computed(() => `/logs/export?${new URLSearchParams(props.filters as Record<string, string>)}`);
const filterClient = (ip: string) => {
    form.client = ip;
    apply();
};

const rows = ref<QueryLogRow[]>([...props.rows]);
const cursor = ref(props.nextCursor);
watch(
    () => props.rows,
    (fresh) => {
        rows.value = [...fresh];
        cursor.value = props.nextCursor;
        expanded.value = null;
    },
);

const loading = ref(false);
const fetchError = ref<string | null>(null);
const getRows = async (params: Record<string, string>): Promise<{ rows: QueryLogRow[]; next_cursor?: string | null } | null> => {
    loading.value = true;
    fetchError.value = null;
    try {
        const response = await fetch(`/logs/rows?${new URLSearchParams({ ...props.filters, ...params } as Record<string, string>)}`, {
            headers: { Accept: 'application/json' },
            credentials: 'same-origin',
        });
        if (!response.ok) throw new Error(String(response.status));
        return await response.json();
    } catch {
        fetchError.value = trans('Could not load query logs.');
        return null;
    } finally {
        loading.value = false;
    }
};
const loadMore = async () => {
    if (!cursor.value) return;
    const page = await getRows({ cursor: cursor.value });
    if (page) {
        rows.value = [...rows.value, ...page.rows];
        cursor.value = page.next_cursor ?? null;
    }
};

// Live Tail: Reverb push (event = "new rows", then fetch them with the current filters); without a socket, poll every 5 s.
const live = ref(false);
const socket = ref(false);
let since = '';
let timer: ReturnType<typeof setInterval> | null = null;
let bound = false;
// Nodes ship 1 s batches and recursion misses are logged after the upstream answers: rows can arrive
// a little out of order, so each fetch looks back a few seconds and drops rows already on screen.
const LOOKBACK_MS = 5000;
const rowKey = (r: QueryLogRow) => `${r.logged_at}|${r.node_id}|${r.client_ip ?? ''}|${r.qname}|${r.qtype}`;
const tail = async () => {
    const lookback = since ? new Date(Date.parse(since) - LOOKBACK_MS).toISOString() : since;
    const page = await getRows({ since: lookback });
    if (!page || !page.rows.length) return;
    const newest = page.rows[page.rows.length - 1].logged_at;
    if (Date.parse(newest) > Date.parse(since || '1970-01-01T00:00:00Z')) since = newest;
    const seen = new Set(rows.value.slice(0, 2000).map(rowKey));
    const fresh = page.rows.filter((r) => !seen.has(rowKey(r)));
    if (fresh.length) rows.value = [...[...fresh].reverse(), ...rows.value].slice(0, MAX_ROWS);
};
const startPolling = () => {
    if (!timer) timer = setInterval(tail, 5000);
};
const stopPolling = () => {
    if (timer) clearInterval(timer);
    timer = null;
};
const startLive = () => {
    since = rows.value[0]?.logged_at ?? new Date().toISOString();
    const echo = window.Echo;
    const connection = echo?.connector.pusher.connection;
    socket.value = connection?.state === 'connected';
    if (echo && connection) {
        echo.private(props.channel).listen('.query-logs', () => live.value && socket.value && tail());
        if (!bound) connection.bind('state_change', ({ current }) => {
            socket.value = current === 'connected';
            if (!live.value) return;
            if (socket.value) stopPolling();
            else startPolling();
        });
        bound = true;
    }
    if (!socket.value) startPolling();
    tail();
};
const stopLive = () => {
    stopPolling();
    window.Echo?.leave(props.channel);
    socket.value = false;
};
watch(live, (on) => (on ? startLive() : stopLive()));
onBeforeUnmount(stopLive);

const expanded = ref<number | null>(null);
const toggle = (index: number) => (expanded.value = expanded.value === index ? null : index);
const { copy, copied } = useClipboard();

const rule = (row: QueryLogRow, action: 'allow' | 'deny') => {
    const domain = bareName(row.qname);
    const message = action === 'deny' ? 'Block :domain for all clients (global deny rule)?' : 'Allow :domain for all clients (global allow rule)?';
    if (!confirm(trans(message, { domain }))) return;
    router.post('/filtering/rules', { action, match_type: 'exact', pattern: domain, policy_id: null, comment: trans('Created from Query Logs') }, { preserveScroll: true, preserveState: true });
};

const rowClass = (row: QueryLogRow) => [
    row.source === 'blocked' ? 'border-l-error' : 'border-l-transparent',
    row.rcode === 'SERVFAIL' ? 'bg-warning/10' : '',
];
const rcodeClass: Record<string, string> = { NOERROR: 'text-success', NXDOMAIN: 'text-warning', SERVFAIL: 'text-warning font-semibold', REFUSED: 'text-error' };
const sourceClass: Record<string, string> = { cache: 'text-info', blocked: 'text-error', upstream: 'text-warning', auth: 'text-success', rewrite: 'text-accent' };
const grid = 'grid grid-cols-[6.5rem_7rem_minmax(8rem,1fr)_3.5rem_4rem_minmax(12rem,2.5fr)_6.5rem_5.5rem_5rem] gap-2';
</script>

<template>
  <Head :title="$t('Query Logs')" />
  <AppLayout :title="$t('Query Logs')">
    <LogsTabs current="/logs" />
    <form class="card border-base-300 mb-4 border p-3" :aria-label="$t('Filters')" @submit.prevent="apply">
      <div class="grid gap-2 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-8">
        <div class="flex gap-2 xl:col-span-2">
          <label class="min-w-0 flex-1">
            <span class="sr-only">{{ $t('Domain') }}</span>
            <input v-model="form.domain" data-page-search class="input input-sm w-full font-mono" :class="{ 'is-invalid': filterErrors.domain }" :placeholder="$t('Domain or *.domain (press /)')" />
          </label>
          <button
            type="button"
            class="btn btn-soft btn-sm shrink-0 sm:hidden"
            :aria-expanded="filtersOpen"
            aria-controls="log-filters-more"
            :aria-label="$t('More filters')"
            @click="filtersOpen = !filtersOpen"
          >
            <SlidersHorizontal class="size-4" :stroke-width="1.5" />
            <span v-if="moreFilters" class="badge badge-primary badge-xs font-mono">{{ moreFilters }}</span>
          </button>
        </div>
        <div id="log-filters-more" :class="filtersOpen ? 'contents' : 'max-sm:hidden sm:contents'">
        <label class="xl:col-span-2">
          <span class="sr-only">{{ $t('Client IP or CIDR') }}</span>
          <input v-model="form.client" class="input input-sm w-full font-mono" :class="{ 'is-invalid': filterErrors.client }" :placeholder="$t('Client IP or CIDR')" />
        </label>
        <select v-model="form.node" class="select select-sm" :aria-label="$t('Node')">
          <option :value="undefined">{{ $t('All nodes') }}</option>
          <option v-for="node in nodes" :key="node.id" :value="node.id">{{ node.name }}</option>
        </select>
        <select v-model="form.qtype" class="select select-sm font-mono" :aria-label="$t('Type')">
          <option :value="undefined">{{ $t('All types') }}</option>
          <option v-for="t in qtypes" :key="t" :value="t">{{ t }}</option>
        </select>
        <select v-model="form.rcode" class="select select-sm font-mono" :aria-label="$t('RCODE')">
          <option :value="undefined">{{ $t('All RCODEs') }}</option>
          <option v-for="r in rcodes" :key="r" :value="r">{{ r }}</option>
        </select>
        <select v-model="form.source" class="select select-sm" :aria-label="$t('Source')">
          <option :value="undefined">{{ $t('All sources') }}</option>
          <option v-for="s in sources" :key="s" :value="s">{{ $t(`source.${s}`) }}</option>
        </select>
        <label class="flex items-center gap-2 text-xs">
          <input
            type="checkbox"
            class="checkbox checkbox-sm"
            :checked="form.log_only === '1'"
            @change="form.log_only = ($event.target as HTMLInputElement).checked ? '1' : undefined"
          />
          {{ $t('Log only') }}
        </label>
        <select v-model="form.protocol" class="select select-sm font-mono uppercase" :aria-label="$t('Protocol')">
          <option :value="undefined">{{ $t('All protocols') }}</option>
          <option v-for="p in protocols" :key="p" :value="p">{{ p }}</option>
        </select>
        <label class="flex items-center gap-1 text-xs xl:col-span-2">
          <span class="text-base-content/60 w-8">{{ $t('From') }}</span>
          <input v-model="form.from" type="datetime-local" class="input input-sm w-full font-mono" :class="{ 'is-invalid': filterErrors.from }" />
        </label>
        <label class="flex items-center gap-1 text-xs xl:col-span-2">
          <span class="text-base-content/60 w-8">{{ $t('To') }}</span>
          <input v-model="form.to" type="datetime-local" class="input input-sm w-full font-mono" :class="{ 'is-invalid': filterErrors.to }" />
        </label>
        </div>
        <div class="flex gap-2 xl:col-span-2">
          <button class="btn btn-primary btn-sm flex-1"><Filter class="size-4" :stroke-width="1.5" /> {{ $t('Apply') }}</button>
          <button type="button" class="btn btn-text btn-sm" :aria-label="$t('Clear filters')" @click="clear"><RotateCcw class="size-4" :stroke-width="1.5" /></button>
        </div>
      </div>
      <p v-for="(message, field) in filterErrors" :key="field" class="text-error mt-1 text-xs" role="alert">{{ message }}</p>
    </form>

    <div class="mb-2 flex flex-wrap items-center gap-2">
      <span v-if="live" class="badge badge-error gap-1" role="status">
        <span class="bg-error-content size-1.5 animate-pulse rounded-full" aria-hidden="true" /> {{ $t('Live') }}
        <span class="font-normal opacity-80">· {{ socket ? $t('streaming') : $t('polling every 5 s') }}</span>
      </span>
      <span v-else class="badge badge-soft gap-1" role="status"><History class="size-3" :stroke-width="1.5" /> {{ $t('History') }}</span>
      <span class="text-base-content/60 text-xs">{{ $t(':count rows', { count: rows.length.toLocaleString() }) }}</span>
      <span v-if="fetchError" class="text-error text-xs" role="alert">{{ fetchError }}</span>
      <a :href="exportUrl" class="btn btn-soft btn-xs ml-auto" download>
        <Download class="size-3.5" :stroke-width="1.5" /> {{ $t('Export CSV') }}
      </a>
      <label class="flex items-center gap-2 text-sm">
        <Radio class="size-4" :stroke-width="1.5" />
        {{ $t('Live Tail') }}
        <input v-model="live" type="checkbox" class="switch switch-error switch-sm" />
      </label>
    </div>

    <div class="card border-base-300 overflow-hidden border">
      <div class="overflow-x-auto">
        <div class="min-w-[64rem]">
          <div :class="grid" class="bg-base-200 text-base-content/70 border-base-300 border-b border-l-2 border-l-transparent px-3 py-2 text-xs font-medium" role="row">
            <span>{{ $t('Time') }}</span><span>{{ $t('Node') }}</span><span>{{ $t('Client') }}</span><span>{{ $t('Proto') }}</span>
            <span>{{ $t('Type') }}</span><span>{{ $t('Domain') }}</span><span>RCODE</span><span>{{ $t('Source') }}</span><span class="text-right">{{ $t('Latency') }}</span>
          </div>
          <VirtualList :count="rows.length" role="rowgroup" :aria-label="$t('Query Logs')">
            <template #default="{ index }">
              <div v-if="rows[index]" class="border-base-300 border-b">
                <button
                  :class="[grid, ...rowClass(rows[index])]"
                  class="hover:bg-base-200 w-full border-l-2 px-3 py-1.5 text-left font-mono text-xs"
                  :aria-expanded="expanded === index"
                  @click="toggle(index)"
                >
                  <span class="text-base-content/70">{{ formatClock(rows[index].logged_at) }}</span>
                  <span class="truncate">{{ rows[index].node }}</span>
                  <span class="truncate">{{ rows[index].client_ip ?? '—' }}</span>
                  <span class="uppercase">{{ rows[index].protocol }}</span>
                  <span>{{ rows[index].qtype }}</span>
                  <span class="flex min-w-0 items-center gap-1">
                    <ChevronDown class="size-3 shrink-0 transition-transform" :class="{ 'rotate-180': expanded === index }" :stroke-width="1.5" />
                    <span class="truncate">{{ rows[index].qname }}</span>
                    <span v-if="rows[index].log_only" class="badge badge-soft badge-warning badge-xs shrink-0 font-sans">{{ $t('Log only') }}</span>
                  </span>
                  <span :class="rcodeClass[rows[index].rcode] ?? ''">{{ rows[index].rcode }}</span>
                  <span class="uppercase" :class="sourceClass[rows[index].source] ?? ''">{{ rows[index].source }}</span>
                  <span class="text-right">{{ formatLatency(rows[index].latency_us) }}</span>
                </button>
                <div v-if="expanded === index" class="bg-base-200/60 space-y-2 px-5 py-3 text-xs">
                  <dl class="grid gap-x-6 gap-y-1 sm:grid-cols-[auto_1fr]">
                    <dt class="text-base-content/60">{{ $t('Answers') }}</dt>
                    <dd>
                      <div v-if="rows[index].answers.length" class="flex items-start gap-2">
                        <ul class="min-w-0 space-y-0.5 font-mono">
                          <li v-for="(answer, i) in rows[index].answers" :key="i" class="break-all">{{ answer }}</li>
                        </ul>
                        <button
                          type="button"
                          class="btn btn-text btn-xs btn-square shrink-0"
                          :aria-label="$t('Copy answers')"
                          @click="copy(rows[index].answers.join('\n'))"
                        >
                          <Copy class="size-3.5" :stroke-width="1.5" />
                        </button>
                        <span v-if="copied" class="text-success" role="status">{{ $t('Copied.') }}</span>
                      </div>
                      <span v-else class="text-base-content/60">{{ $t('No answer data') }}</span>
                    </dd>
                    <template v-if="rows[index].ede_code != null">
                      <dt class="text-base-content/60">EDE</dt>
                      <dd class="font-mono">{{ rows[index].ede_code }} · {{ edeNames[rows[index].ede_code!] ?? $t('Unknown code') }}</dd>
                    </template>
                    <dt class="text-base-content/60">{{ $t('Matched rule') }}</dt><dd class="font-mono">{{ rows[index].matched_rule ?? '—' }}</dd>
                    <dt class="text-base-content/60">{{ $t('Timestamp (UTC)') }}</dt><dd class="font-mono">{{ rows[index].logged_at }}</dd>
                    <dt class="text-base-content/60">{{ $t('Node ID') }}</dt><dd class="font-mono">{{ rows[index].node_id }}</dd>
                    <template v-if="rows[index].log_only">
                      <dt class="text-base-content/60">{{ $t('Blocklist') }}</dt>
                      <dd><span class="badge badge-soft badge-warning badge-xs">{{ $t('Log only') }}</span> {{ $t('Log only list matched (would have been blocked)') }}</dd>
                    </template>
                    <template v-if="rows[index].flags & 1">
                      <dt class="text-base-content/60">{{ $t('Flags') }}</dt><dd class="text-warning">{{ $t('High-entropy label (possible tunneling)') }}</dd>
                    </template>
                  </dl>
                  <div class="flex flex-wrap gap-2">
                    <template v-if="can.filter">
                      <button class="btn btn-outline btn-success btn-xs" @click="rule(rows[index], 'allow')"><ShieldCheck class="size-3.5" :stroke-width="1.5" /> {{ $t('Allow domain') }}</button>
                      <button class="btn btn-outline btn-error btn-xs" @click="rule(rows[index], 'deny')"><Ban class="size-3.5" :stroke-width="1.5" /> {{ $t('Block domain') }}</button>
                    </template>
                    <button v-if="rows[index].client_ip" class="btn btn-outline btn-xs" @click="filterClient(rows[index].client_ip ?? '')">
                      <Filter class="size-3.5" :stroke-width="1.5" /> {{ $t('Filter this client') }}
                    </button>
                  </div>
                </div>
              </div>
            </template>
            <template #empty>
              <p class="text-base-content/60 p-8 text-center text-sm">{{ live ? $t('Waiting for new queries…') : $t('No queries match these filters.') }}</p>
            </template>
          </VirtualList>

        </div>
      </div>
    </div>

    <div v-if="!live && cursor" class="mt-3 flex justify-center">
      <button class="btn btn-outline btn-sm" :disabled="loading" @click="loadMore">{{ loading ? $t('Loading…') : $t('Load more') }}</button>
    </div>
  </AppLayout>
</template>
