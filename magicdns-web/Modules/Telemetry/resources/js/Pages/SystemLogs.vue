<script setup lang="ts">
import { Head, router } from '@inertiajs/vue3';
import { useClipboard } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { ChevronDown, Copy, Download, Filter, History, Pause, Play, Radio, RotateCcw, ServerCrash, TriangleAlert, WrapText } from 'lucide-vue-next';
import { computed, nextTick, onBeforeUnmount, reactive, ref, watch } from 'vue';
import VirtualList from '@/Components/VirtualList.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import { appendRows, formatLine, toQuery, type SystemLogFilters, type SystemLogRow } from '../systemLogs';
import { formatClock } from '../telemetryTypes';

const props = defineProps<{
    filters: SystemLogFilters;
    filterErrors: Record<string, string>;
    rows: SystemLogRow[];
    nextCursor: string | null;
    histogram: Record<string, number>;
    sources: { value: string; label: string }[];
    levels: string[];
    lastFailingNode: string | null;
    retentionDays: number;
    channel: string;
    bufferSize: number;
}>();

const sourceLabels: Record<string, string> = { app: 'Application', queue: 'Queue', scheduler: 'Scheduler', auth: 'Authentication', web: 'Web', gateway: 'Gateway' };
const sourceLabel = (s: { value: string; label: string }) => (sourceLabels[s.value] ? trans(sourceLabels[s.value]) : s.label);
const levelClass: Record<string, string> = { DEBUG: 'text-base-content/50', INFO: 'text-info', NOTICE: 'text-primary', WARN: 'text-warning', ERROR: 'text-error font-semibold' };
const levelBar: Record<string, string> = { DEBUG: 'bg-base-content/30', INFO: 'bg-info', NOTICE: 'bg-primary', WARN: 'bg-warning', ERROR: 'bg-error' };

// ---- Filters (server side; datetime-local works in local time, the server takes ISO-8601) ----
const toLocalInput = (iso?: string) => (iso ? new Date(new Date(iso).getTime() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16) : '');
const isOn = (v: unknown) => v === true || v === '1' || v === 'true';
const form = reactive({
    sources: [...(props.filters.sources ?? [])],
    levels: [...(props.filters.levels ?? [])],
    q: props.filters.q ?? '',
    regex: isOn(props.filters.regex),
    from: toLocalInput(props.filters.from),
    to: toLocalInput(props.filters.to),
});
const mode = ref<'history' | 'live'>('history');
const query = (): Record<string, string | string[]> => {
    const period = mode.value === 'history' ? { from: form.from ? new Date(form.from).toISOString() : '', to: form.to ? new Date(form.to).toISOString() : '' } : {};
    return Object.fromEntries(
        Object.entries({ sources: form.sources, levels: form.levels, q: form.q, regex: form.regex && form.q ? '1' : '', ...period }).filter(([, v]) => v.length),
    );
};
const apply = () => router.get('/system-logs', query(), { preserveState: true, preserveScroll: true });
const clear = () => {
    Object.assign(form, { sources: [], levels: [], q: '', regex: false, from: '', to: '' });
    apply();
};
const toggleLevel = (level: string) => {
    form.levels = form.levels.includes(level) ? form.levels.filter((l) => l !== level) : [...form.levels, level];
};
const onlyErrors = () => {
    form.levels = ['ERROR'];
    apply();
};
const failingNode = () => {
    if (!props.lastFailingNode) return;
    form.sources = [props.lastFailingNode];
    apply();
};
const failingNodeName = computed(() => props.sources.find((s) => s.value === props.lastFailingNode)?.label ?? null);
const exportUrl = computed(() => `/system-logs/export?${toQuery(props.filters)}`);
const total = computed(() => Object.values(props.histogram).reduce((a, b) => a + b, 0));

// ---- Rows: history = newest first with "load more"; live = buffer oldest first, capped at bufferSize ----
const history = ref<SystemLogRow[]>([...props.rows]);
const cursor = ref(props.nextCursor);
const buffer = ref<SystemLogRow[]>([]);
const shown = computed(() => (mode.value === 'live' ? buffer.value : history.value));
const loading = ref(false);
const fetchError = ref<string | null>(null);
const getRows = async (extra: Record<string, string>): Promise<{ rows: SystemLogRow[]; next_cursor?: string | null } | null> => {
    loading.value = true;
    fetchError.value = null;
    try {
        const filters = mode.value === 'live' ? { ...props.filters, from: undefined, to: undefined } : props.filters;
        const response = await fetch(`/system-logs/rows?${toQuery(filters, extra)}`, { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
        if (!response.ok) throw new Error(String(response.status));
        return await response.json();
    } catch {
        fetchError.value = trans('Could not load the system logs.');
        return null;
    } finally {
        loading.value = false;
    }
};
const loadMore = async () => {
    if (!cursor.value) return;
    const page = await getRows({ cursor: cursor.value });
    if (page) {
        history.value = [...history.value, ...page.rows];
        cursor.value = page.next_cursor ?? null;
    }
};

// Live: the private channel only says "rows arrived" (≤ 1/s); the page fetches them with its filters (`since`).
// Without a socket it polls every 5 s. Paused = signals are counted, not fetched; resuming fetches what was missed.
const LOOKBACK_MS = 5000; // node logs arrive in batches, slightly out of order: look back and drop duplicates
const follow = ref(true);
const paused = ref(false);
const missed = ref(0);
const socket = ref(false);
const list = ref<InstanceType<typeof VirtualList> | null>(null);
let since = '';
let timer: ReturnType<typeof setInterval> | null = null;
let bound = false;
const tail = async () => {
    const lookback = since ? new Date(Date.parse(since) - LOOKBACK_MS).toISOString() : new Date(Date.now() - 60000).toISOString();
    const page = await getRows({ since: lookback });
    if (!page || mode.value !== 'live') return;
    missed.value = 0;
    if (page.rows.length) since = page.rows[page.rows.length - 1].logged_at;
    buffer.value = appendRows(buffer.value, page.rows, props.bufferSize);
    if (follow.value && buffer.value.length) {
        await nextTick();
        list.value?.scrollToIndex(buffer.value.length - 1);
    }
};
const signal = (count = 1) => {
    if (paused.value) missed.value += count;
    else tail();
};
const startPolling = () => (timer ??= setInterval(() => signal(0), 5000));
const stopPolling = () => {
    if (timer) clearInterval(timer);
    timer = null;
};
const startLive = () => {
    // Seed with the newest page (same filters, no period), oldest first.
    buffer.value = [...props.rows].slice(0, props.bufferSize).reverse();
    since = buffer.value[buffer.value.length - 1]?.logged_at ?? '';
    const echo = window.Echo;
    const connection = echo?.connector.pusher.connection;
    socket.value = connection?.state === 'connected';
    if (echo && connection) {
        echo.private(props.channel).listen('.system-logs', (e) => {
            if (mode.value === 'live' && socket.value) signal((e as { count?: number }).count ?? 1);
        });
        if (!bound)
            connection.bind('state_change', ({ current }) => {
                socket.value = current === 'connected';
                if (mode.value !== 'live') return;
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
    paused.value = false;
    missed.value = 0;
};
const setMode = (next: 'history' | 'live') => {
    if (mode.value === next) return;
    mode.value = next;
    expanded.value = null;
    if (next === 'history') stopLive();
    // Live has no period: reload the newest rows without from/to, then start.
    if (next === 'live' && (props.filters.from || props.filters.to)) apply();
    else if (next === 'live') startLive();
};
watch(
    () => props.rows,
    (fresh) => {
        history.value = [...fresh];
        cursor.value = props.nextCursor;
        expanded.value = null;
        if (mode.value === 'live') {
            stopLive();
            startLive();
        }
    },
);
watch(paused, (on) => !on && missed.value > 0 && tail());
onBeforeUnmount(stopLive);

// ---- Row details ----
const expanded = ref<number | null>(null);
const toggle = (index: number) => (expanded.value = expanded.value === index ? null : index);
const wrap = ref(false);
const { copy, copied } = useClipboard();
const stamp = (iso: string) => `${new Date(iso).toLocaleDateString([], { day: '2-digit', month: '2-digit' })} ${formatClock(iso)}`;
const origin = (r: SystemLogRow) => (r.node_id ? `node/${r.node ?? r.node_id}` : r.source);
const fieldEntries = (r: SystemLogRow) => (r.fields ? Object.entries(r.fields) : []);
const grid = 'grid grid-cols-[9.5rem_3.5rem_8rem_8rem_minmax(16rem,1fr)] gap-2';
</script>

<template>
  <Head :title="$t('System logs')" />
  <AppLayout :title="$t('System logs')">
    <form class="card border-base-300 mb-4 border p-3" :aria-label="$t('Filters')" @submit.prevent="apply">
      <div class="flex flex-wrap items-end gap-2">
        <details class="relative">
          <summary class="btn btn-soft btn-sm" :aria-label="$t('Sources')">
            {{ $t('Sources') }}
            <span v-if="form.sources.length" class="badge badge-primary badge-xs font-mono">{{ form.sources.length }}</span>
            <ChevronDown class="size-3.5" :stroke-width="1.5" />
          </summary>
          <fieldset class="bg-base-100 border-base-300 absolute z-20 mt-1 max-h-72 w-60 overflow-y-auto rounded-lg border p-2 shadow-sm">
            <legend class="sr-only">{{ $t('Sources') }}</legend>
            <label v-for="s in sources" :key="s.value" class="hover:bg-base-200 flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-sm">
              <input v-model="form.sources" type="checkbox" class="checkbox checkbox-sm" :value="s.value" />
              <span class="truncate" :class="{ 'font-mono': s.value.startsWith('node:') }">{{ sourceLabel(s) }}</span>
            </label>
          </fieldset>
        </details>
        <div class="join" role="group" :aria-label="$t('Level')">
          <button
            v-for="level in levels"
            :key="level"
            type="button"
            class="btn btn-sm join-item font-mono text-xs"
            :class="form.levels.includes(level) ? 'btn-primary' : 'btn-outline'"
            :aria-pressed="form.levels.includes(level)"
            @click="toggleLevel(level)"
          >
            {{ level }}
          </button>
        </div>
        <label class="min-w-48 flex-1">
          <span class="sr-only">{{ $t('Search the message') }}</span>
          <input v-model="form.q" data-page-search class="input input-sm w-full font-mono" :class="{ 'is-invalid': filterErrors.q }" maxlength="200" :placeholder="form.regex ? $t('Regular expression') : $t('Search the message (press /)')" />
        </label>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="form.regex" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Regex') }}
        </label>
        <template v-if="mode === 'history'">
          <label class="flex items-center gap-1 text-xs">
            <span class="text-base-content/60">{{ $t('From') }}</span>
            <input v-model="form.from" type="datetime-local" class="input input-sm font-mono" :class="{ 'is-invalid': filterErrors.from }" />
          </label>
          <label class="flex items-center gap-1 text-xs">
            <span class="text-base-content/60">{{ $t('To') }}</span>
            <input v-model="form.to" type="datetime-local" class="input input-sm font-mono" :class="{ 'is-invalid': filterErrors.to }" />
          </label>
        </template>
        <button class="btn btn-primary btn-sm"><Filter class="size-4" :stroke-width="1.5" /> {{ $t('Apply') }}</button>
        <button type="button" class="btn btn-text btn-sm" :aria-label="$t('Clear filters')" @click="clear"><RotateCcw class="size-4" :stroke-width="1.5" /></button>
      </div>
      <div class="mt-2 flex flex-wrap items-center gap-2 text-xs">
        <span class="text-base-content/60">{{ $t('Quick filters') }}:</span>
        <button type="button" class="btn btn-soft btn-xs" @click="onlyErrors"><TriangleAlert class="size-3.5" :stroke-width="1.5" /> {{ $t('Errors only') }}</button>
        <button v-if="lastFailingNode" type="button" class="btn btn-soft btn-xs" @click="failingNode">
          <ServerCrash class="size-3.5" :stroke-width="1.5" /> {{ $t('Last failing node') }} <span class="font-mono">{{ failingNodeName }}</span>
        </button>
      </div>
      <p v-for="(message, field) in filterErrors" :key="field" class="text-error mt-1 text-xs" role="alert">{{ message }}</p>
    </form>

    <section v-if="mode === 'history'" class="card border-base-300 mb-4 border p-3" :aria-label="$t('Rows per level')">
      <div class="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
        <span class="text-base-content/60">{{ $t(':count rows in the period', { count: total.toLocaleString() }) }}</span>
        <span v-for="level in levels" :key="level" class="flex items-center gap-1 font-mono">
          <span class="size-2 rounded-full" :class="levelBar[level]" aria-hidden="true" /> {{ level }} {{ (histogram[level] ?? 0).toLocaleString() }}
        </span>
      </div>
      <div v-if="total" class="bg-base-200 mt-2 flex h-2 overflow-hidden rounded-full" aria-hidden="true">
        <span v-for="level in levels" :key="level" :class="levelBar[level]" :style="{ width: `${(100 * (histogram[level] ?? 0)) / total}%` }" />
      </div>
    </section>

    <div class="mb-2 flex flex-wrap items-center gap-2">
      <div class="join" role="group" :aria-label="$t('Mode')">
        <button type="button" class="btn btn-sm join-item" :class="mode === 'live' ? 'btn-error' : 'btn-outline'" :aria-pressed="mode === 'live'" @click="setMode('live')">
          <Radio class="size-4" :stroke-width="1.5" /> {{ $t('Live') }}
        </button>
        <button type="button" class="btn btn-sm join-item" :class="mode === 'history' ? 'btn-primary' : 'btn-outline'" :aria-pressed="mode === 'history'" @click="setMode('history')">
          <History class="size-4" :stroke-width="1.5" /> {{ $t('History') }}
        </button>
      </div>
      <template v-if="mode === 'live'">
        <span class="badge badge-soft gap-1" role="status">
          <span class="size-1.5 rounded-full" :class="paused ? 'bg-warning' : 'bg-error motion-safe:animate-pulse'" aria-hidden="true" />
          {{ paused ? $t('Paused') : socket ? $t('streaming') : $t('polling every 5 s') }}
          <span v-if="paused && missed" class="font-mono">· {{ $t(':count new', { count: String(missed) }) }}</span>
        </span>
        <button type="button" class="btn btn-soft btn-sm" :aria-pressed="paused" @click="paused = !paused">
          <component :is="paused ? Play : Pause" class="size-4" :stroke-width="1.5" /> {{ paused ? $t('Resume') : $t('Pause') }}
        </button>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="follow" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Follow') }}
        </label>
        <span class="text-base-content/60 text-xs">{{ $t('Last :count lines', { count: String(bufferSize) }) }}</span>
      </template>
      <span v-else class="text-base-content/60 text-xs">{{ $t(':count rows', { count: history.length.toLocaleString() }) }}</span>
      <span v-if="fetchError" class="text-error text-xs" role="alert">{{ fetchError }}</span>
      <div class="ml-auto flex items-center gap-2">
        <button type="button" class="btn btn-text btn-sm" :aria-pressed="wrap" :title="$t('Wrap lines')" @click="wrap = !wrap">
          <WrapText class="size-4" :stroke-width="1.5" /> <span class="max-sm:sr-only">{{ $t('Wrap lines') }}</span>
        </button>
        <a :href="exportUrl" class="btn btn-outline btn-sm" download><Download class="size-4" :stroke-width="1.5" /> {{ $t('Export .log') }}</a>
      </div>
    </div>

    <div class="card border-base-300 overflow-hidden border">
      <div class="overflow-x-auto">
        <div class="min-w-[52rem]">
          <div :class="grid" class="bg-base-200 text-base-content/70 border-base-300 border-b px-3 py-2 text-xs font-medium" role="row">
            <span>{{ $t('Time') }}</span><span>{{ $t('Level') }}</span><span>{{ $t('Source') }}</span><span>{{ $t('Component') }}</span><span>{{ $t('Message') }}</span>
          </div>
          <VirtualList ref="list" :count="shown.length" role="rowgroup" :aria-label="$t('System logs')" :aria-busy="loading">
            <template #default="{ index }">
              <div v-if="shown[index]" class="border-base-300 border-b">
                <button
                  :class="grid"
                  class="hover:bg-base-200 w-full px-3 py-1.5 text-left font-mono text-xs"
                  :aria-expanded="expanded === index"
                  @click="toggle(index)"
                >
                  <span class="text-base-content/70">{{ stamp(shown[index].logged_at) }}</span>
                  <span :class="levelClass[shown[index].level] ?? ''">{{ shown[index].level }}</span>
                  <span class="truncate">{{ origin(shown[index]) }}</span>
                  <span class="text-base-content/70 truncate">{{ shown[index].target }}</span>
                  <span class="flex min-w-0 items-start gap-1">
                    <ChevronDown class="mt-0.5 size-3 shrink-0 transition-transform" :class="{ 'rotate-180': expanded === index }" :stroke-width="1.5" />
                    <span :class="wrap ? 'whitespace-pre-wrap break-all' : 'truncate'">{{ shown[index].message }}</span>
                  </span>
                </button>
                <div v-if="expanded === index" class="bg-base-200/60 space-y-2 px-5 py-3 text-xs">
                  <dl class="grid gap-x-6 gap-y-1 sm:grid-cols-[auto_1fr]">
                    <dt class="text-base-content/60">{{ $t('Timestamp (UTC)') }}</dt><dd class="font-mono">{{ shown[index].logged_at }}</dd>
                    <template v-for="[key, value] in fieldEntries(shown[index])" :key="key">
                      <dt class="text-base-content/60 font-mono">{{ key }}</dt>
                      <dd class="font-mono break-all">{{ typeof value === 'string' ? value : JSON.stringify(value) }}</dd>
                    </template>
                  </dl>
                  <p v-if="!fieldEntries(shown[index]).length" class="text-base-content/60">{{ $t('No structured fields.') }}</p>
                  <div class="flex items-center gap-2">
                    <button type="button" class="btn btn-outline btn-xs" @click="copy(formatLine(shown[index]))"><Copy class="size-3.5" :stroke-width="1.5" /> {{ $t('Copy line') }}</button>
                    <span v-if="copied" class="text-success" role="status">{{ $t('Copied.') }}</span>
                  </div>
                </div>
              </div>
            </template>
            <template #empty>
              <p class="text-base-content/60 p-8 text-center text-sm">
                {{ loading ? $t('Loading…') : mode === 'live' ? $t('Waiting for new lines…') : $t('No log lines match these filters.') }}
              </p>
            </template>
          </VirtualList>
        </div>
      </div>
    </div>

    <div class="mt-3 flex flex-wrap items-center gap-3">
      <p class="text-base-content/60 text-xs">{{ $t('System logs are kept for :days days.', { days: String(retentionDays) }) }}</p>
      <button v-if="mode === 'history' && cursor" class="btn btn-outline btn-sm ml-auto" :disabled="loading" @click="loadMore">{{ loading ? $t('Loading…') : $t('Load more') }}</button>
    </div>
  </AppLayout>
</template>
