<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { useDebounceFn, useLocalStorage } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { ArrowLeft, Eraser, FilePlus2, FileText, Keyboard, Network, Plus, Search, Server, Siren, UserRound } from 'lucide-vue-next';
import { computed, nextTick, ref, watch, type Component } from 'vue';
import { useAuth } from '@/composables/useAuth';
import { fuzzyScore } from '@/composables/fuzzy';
import { useNavigation } from '@/composables/useNavigation';

interface ZoneHit { id: string; name: string; type: string }
interface NodeHit { id: string; name: string; status: string; manageable: boolean }
/** GET /palette/search response (PaletteSearchController): every group always present, empty when out of scope. */
interface RecordHit { id: string; zone_id: string; zone: string; name: string; type: string; content: string }
interface IncidentHit { id: string; title: string; severity: string; status: string }
interface UserHit { id: string; name: string; email: string }
interface Results { zones: ZoneHit[]; nodes: NodeHit[]; records: RecordHit[]; incidents: IncidentHit[]; users: UserHit[] }
/** Entity picked earlier, listed under "Recent" (names and links only). */
interface RecentHit { id: string; group: string; label: string; hint?: string; href: string; kind: 'zone' | 'record' | 'node' | 'incident' | 'user' }
interface Item {
    id: string;
    group: string;
    label: string;
    hint?: string;
    mono?: boolean;
    status?: string;
    icon: Component;
    score: number;
    run: () => void;
}
/** root = everything; zone/node = pick the target of an action (new record, cache flush). */
type Mode = 'root' | 'zone' | 'node';
/** Scope tabs (D4): narrow the search to one group. */
type Scope = 'all' | 'zones' | 'records' | 'nodes' | 'users' | 'pages';
const scopes: { id: Scope; label: string }[] = [
    { id: 'all', label: 'All' },
    { id: 'zones', label: 'Zones' },
    { id: 'records', label: 'Records' },
    { id: 'nodes', label: 'Servers' },
    { id: 'users', label: 'Users' },
    { id: 'pages', label: 'Screens' },
];
const kindIcon: Record<RecentHit['kind'], Component> = { zone: Network, record: FileText, node: Server, incident: Siren, user: UserRound };

const open = defineModel<boolean>('open', { required: true });
const emit = defineEmits<{ help: [] }>();

const { can } = useAuth();
const { pages } = useNavigation();
const dialog = ref<HTMLDialogElement | null>(null);
const input = ref<HTMLInputElement | null>(null);
const query = ref('');
const mode = ref<Mode>('root');
const scope = ref<Scope>('all');
const active = ref(0);
const empty = (): Results => ({ zones: [], nodes: [], records: [], incidents: [], users: [] });
const results = ref<Results>(empty());
const recent = useLocalStorage<RecentHit[]>('magicdns:palette-recent', []);
const loading = ref(false);
let controller: AbortController | null = null;

const visit = (href: string) => {
    open.value = false;
    router.visit(href);
};

const openHit = (hit: RecentHit) => {
    recent.value = [hit, ...recent.value.filter((r) => !(r.kind === hit.kind && r.id === hit.id))].slice(0, 6);
    visit(hit.href);
};

const pick = (next: Mode) => {
    mode.value = next;
    query.value = '';
    search();
    input.value?.focus();
};

const actions = computed(() => [
    { id: 'new-zone', label: 'New zone', icon: Plus, show: can('zones.manage'), run: () => visit('/zones?create=1') },
    { id: 'new-record', label: 'New record…', hint: trans('Choose a zone'), icon: FilePlus2, show: can('records.manage'), run: () => pick('zone') },
    { id: 'flush-cache', label: 'Flush cache on a node…', hint: trans('Choose a node'), icon: Eraser, show: can('nodes.manage'), run: () => pick('node') },
    { id: 'latest-incident', label: 'Open latest incident', icon: Siren, show: can('telemetry.view'), run: () => visit('/incidents/latest') },
    { id: 'shortcuts', label: 'Keyboard shortcuts', hint: '?', icon: Keyboard, show: true, run: () => { open.value = false; emit('help'); } },
].filter((a) => a.show));

const flushCache = (node: NodeHit) => {
    if (!confirm(trans('Flush the whole DNS cache of :name?', { name: node.name }))) return;
    open.value = false;
    router.post(`/nodes/${node.id}/cache/flush`, {}, { preserveScroll: true });
};

/** Keeps the matches of $q (all when $q is empty), best first. */
function rank<T>(list: T[], text: (item: T) => string, q: string, keepUnmatched = false): { item: T; score: number }[] {
    return list
        .map((item) => ({ item, score: fuzzyScore(q, text(item)) ?? (keepUnmatched ? -1 : null) }))
        .filter((r): r is { item: T; score: number } => r.score !== null)
        .sort((a, b) => b.score - a.score);
}

const items = computed<Item[]>(() => {
    const q = query.value.trim();
    // Server results matched by substring; fuzzy only orders them.
    const zones = rank(results.value.zones, (z) => z.name, q, true);
    const nodes = rank(results.value.nodes.filter((n) => mode.value !== 'node' || n.manageable), (n) => n.name, q, true);

    if (mode.value === 'zone') {
        return zones.map(({ item: z, score }) => ({
            id: `zone-${z.id}`, group: 'Choose a zone', label: z.name, hint: z.type, mono: true, icon: Network, score,
            run: () => visit(`/zones/${z.id}?record=new`),
        }));
    }
    if (mode.value === 'node') {
        return nodes.map(({ item: n, score }) => ({
            id: `node-${n.id}`, group: 'Choose a node', label: n.name, hint: trans(`node.${n.status}`), status: n.status, mono: true, icon: Server, score,
            run: () => flushCache(n),
        }));
    }

    const entity = (hit: RecentHit, extra: Partial<Item> = {}): Item => ({
        id: `${hit.kind}-${hit.id}`, group: hit.group, label: hit.label, hint: hit.hint, mono: hit.kind !== 'incident' && hit.kind !== 'user',
        icon: kindIcon[hit.kind], score: 0, run: () => openHit(hit), ...extra,
    });
    const show = (s: Scope) => scope.value === 'all' || scope.value === s;
    const searching = !!q || scope.value !== 'all';
    const pageItems = (list: { item: (typeof pages.value)[number]; score: number }[]) =>
        list.map(({ item: p, score }) => ({
            id: `page-${p.href}`, group: 'Pages', label: p.label, icon: p.icon, score,
            run: () => (p.external ? (window.location.href = p.href) : visit(p.href)),
        }));

    // Typing usually means "jump to that zone/record/node": entities first, then actions and pages. Server results are
    // already scoped and ordered (records by FQDN or IP, incidents open first); fuzzy only orders zones and nodes.
    return [
        ...(!searching ? recent.value : []).map((hit) => entity({ ...hit, group: 'Recent' }, { id: `recent-${hit.kind}-${hit.id}` })),
        ...(searching && show('zones') ? zones : []).map(({ item: z, score }) =>
            entity({ id: z.id, kind: 'zone', group: 'Zones', label: z.name, hint: z.type, href: `/zones/${z.id}` }, { score })),
        ...(searching && show('records') ? results.value.records : []).map((r) =>
            entity({
                id: r.id, kind: 'record', group: 'Records', label: `${r.name === '@' ? r.zone : `${r.name}.${r.zone}`} ${r.type} ${r.content}`,
                hint: r.zone, href: `/zones/${r.zone_id}?highlight=${r.id}`,
            })),
        ...(searching && show('nodes') ? nodes : []).map(({ item: n, score }) =>
            entity({ id: n.id, kind: 'node', group: 'Servers', label: n.name, hint: trans(`node.${n.status}`), href: `/topology?node=${n.id}` }, { score, status: n.status })),
        ...(searching && scope.value === 'all' ? results.value.incidents : []).map((i) =>
            entity({ id: i.id, kind: 'incident', group: 'Incidents', label: i.title, hint: i.severity.toUpperCase(), href: `/incidents?selected=${i.id}` })),
        ...(searching && show('users') ? results.value.users : []).map((u) =>
            entity({ id: u.id, kind: 'user', group: 'Users', label: u.name, hint: u.email, href: `/users?highlight=${u.id}` })),
        ...(scope.value === 'all' ? rank(actions.value, (a) => trans(a.label), q) : []).map(({ item: a, score }) => ({ ...a, id: `action-${a.id}`, group: 'Actions', score })),
        ...(show('pages') ? pageItems(rank(pages.value, (p) => trans(p.label), q)) : []),
    ];
});

const groups = computed(() => {
    const map = new Map<string, { item: Item; index: number }[]>();
    items.value.forEach((item, index) => map.set(item.group, [...(map.get(item.group) ?? []), { item, index }]));
    return [...map.entries()].map(([label, entries]) => ({ label, entries }));
});

const activeId = computed(() => (items.value[active.value] ? `palette-${items.value[active.value].id}` : undefined));

async function fetchResults() {
    const q = query.value.trim();
    if (mode.value === 'root' && (scope.value === 'pages' || (!q && scope.value === 'all'))) {
        results.value = empty();
        return;
    }
    // Pickers search zones/nodes only; the root search narrows to the scope tab.
    const scopeParam = mode.value === 'zone' ? 'zones' : mode.value === 'node' ? 'nodes' : scope.value;
    controller?.abort();
    controller = new AbortController();
    loading.value = true;
    try {
        const response = await fetch(`/palette/search?${new URLSearchParams({ q, scope: scopeParam })}`, {
            headers: { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
            signal: controller.signal,
        });
        if (response.ok) results.value = { ...empty(), ...(await response.json()) };
    } catch {
        // Aborted by a newer keystroke, or offline: keep the previous results.
    } finally {
        loading.value = false;
    }
}
const search = useDebounceFn(fetchResults, 200);

watch([query, scope], () => {
    active.value = 0;
    search();
});
watch(items, () => {
    if (active.value >= items.value.length) active.value = 0;
});

watch(open, async (isOpen) => {
    if (isOpen) {
        query.value = '';
        mode.value = 'root';
        scope.value = 'all';
        active.value = 0;
        results.value = empty();
        dialog.value?.showModal();
        await nextTick();
        input.value?.focus();
    } else if (dialog.value?.open) {
        dialog.value.close();
    }
});

const move = async (delta: number) => {
    const count = items.value.length;
    if (!count) return;
    active.value = (active.value + delta + count) % count;
    await nextTick();
    if (activeId.value) document.getElementById(activeId.value)?.scrollIntoView({ block: 'nearest' });
};

const back = () => pick('root');

function onKeydown(event: KeyboardEvent) {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        move(event.key === 'ArrowDown' ? 1 : -1);
    } else if (event.key === 'Enter') {
        event.preventDefault();
        items.value[active.value]?.run();
    } else if (event.key === 'Backspace' && !query.value && mode.value !== 'root') {
        event.preventDefault();
        back();
    }
}

// Esc in a picker goes back one step instead of closing.
function onCancel(event: Event) {
    if (mode.value !== 'root') {
        event.preventDefault();
        back();
    }
}

// Focus trap: Tab cycles through the dialog's own controls (the native modal leaks to the browser chrome).
function onTab(event: KeyboardEvent) {
    const focusable = [...(dialog.value?.querySelectorAll<HTMLElement>('input, button:not([disabled])') ?? [])];
    if (!focusable.length) return;
    event.preventDefault();
    const index = focusable.indexOf(document.activeElement as HTMLElement);
    focusable[(index + (event.shiftKey ? -1 : 1) + focusable.length) % focusable.length].focus();
}

const statusDot: Record<string, string> = {
    online: 'bg-success',
    degraded: 'bg-warning',
    maintenance: 'bg-warning',
    offline: 'bg-error',
    isolated: 'bg-error',
};
const isMac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform);
const placeholder = computed(() => ({
    root: trans('Search zones, records, IPs, servers, incidents…'),
    zone: trans('Search zones by name…'),
    node: trans('Search nodes by name…'),
})[mode.value]);
</script>

<template>
  <dialog
    ref="dialog"
    data-palette
    class="bg-base-100 text-base-content border-base-300 mx-auto mb-auto mt-[8vh] w-[min(600px,calc(100vw-2rem))] max-w-none overflow-hidden rounded-[13px] border p-0 shadow-xl backdrop:bg-black/40"
    :aria-label="$t('Command palette')"
    @close="open = false"
    @cancel="onCancel"
    @keydown.tab="onTab"
    @click.self="open = false"
  >
    <div class="flex max-h-[min(72vh,600px)] flex-col">
      <div class="border-base-300 flex items-center gap-2 border-b px-3">
        <button v-if="mode !== 'root'" type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('Back')" @click="back">
          <ArrowLeft class="size-4" :stroke-width="1.5" />
        </button>
        <Search v-else class="text-base-content/50 size-4 shrink-0" :stroke-width="1.5" aria-hidden="true" />
        <input
          ref="input"
          v-model="query"
          type="text"
          role="combobox"
          aria-autocomplete="list"
          aria-expanded="true"
          aria-controls="palette-listbox"
          :aria-activedescendant="activeId"
          :aria-label="placeholder"
          :placeholder="placeholder"
          autocomplete="off"
          spellcheck="false"
          class="h-12 min-w-0 flex-1 bg-transparent text-sm outline-none"
          @keydown="onKeydown"
        />
        <span v-if="loading" class="loading loading-spinner loading-xs text-base-content/50" aria-hidden="true" />
        <kbd class="kbd kbd-sm hidden sm:inline-flex">Esc</kbd>
      </div>
      <div v-if="mode === 'root'" class="border-base-300 flex gap-1 overflow-x-auto border-b px-2 py-1.5" role="tablist" :aria-label="$t('Search scope')">
        <button
          v-for="s in scopes"
          :key="s.id"
          type="button"
          role="tab"
          class="btn btn-xs shrink-0"
          :class="scope === s.id ? 'btn-soft btn-primary' : 'btn-text'"
          :aria-selected="scope === s.id"
          @click="scope = s.id; input?.focus()"
        >
          {{ $t(s.label) }}
        </button>
      </div>

      <div id="palette-listbox" role="listbox" :aria-label="$t('Results')" class="flex-1 overflow-y-auto py-1">
        <div v-for="group in groups" :key="group.label" role="group" :aria-labelledby="`palette-group-${group.label}`">
          <div :id="`palette-group-${group.label}`" class="text-base-content/50 px-3.5 pb-1 pt-2.5 text-[11px] font-semibold uppercase tracking-wide">
            {{ $t(group.label) }}
          </div>
          <div
            v-for="{ item, index } in group.entries"
            :id="`palette-${item.id}`"
            :key="item.id"
            role="option"
            :aria-selected="index === active"
            class="mx-1.5 flex cursor-pointer items-center gap-3 rounded-lg px-2.5 py-2 text-sm"
            :class="index === active ? 'bg-primary/10 text-primary' : ''"
            @mousemove="active = index"
            @click="item.run()"
          >
            <component :is="item.icon" class="size-4 shrink-0 opacity-70" :stroke-width="1.5" aria-hidden="true" />
            <span class="min-w-0 flex-1 truncate" :class="{ 'font-mono': item.mono }">{{ item.mono ? item.label : $t(item.label) }}</span>
            <span v-if="item.status" class="size-2 shrink-0 rounded-full" :class="statusDot[item.status] ?? 'bg-base-content/30'" aria-hidden="true" />
            <span v-if="item.hint" class="text-base-content/50 shrink-0 text-xs">{{ item.hint }}</span>
          </div>
        </div>
        <p v-if="!items.length && !loading" class="text-base-content/60 px-5 py-8 text-center text-sm">
          {{ query || mode === 'root' ? $t('No results for “:query”.', { query }) : mode === 'zone' ? $t('No zones found.') : $t('No nodes you can manage.') }}
        </p>
      </div>

      <div class="border-base-300 bg-base-200/60 text-base-content/60 flex flex-wrap justify-between gap-x-3 gap-y-1 border-t px-3.5 py-2 text-xs">
        <span>{{ $t('↑↓ navigate · Enter open · Esc close') }}</span>
        <span v-if="mode === 'root'" class="font-mono" :title="$t('Search operators')">{{ $t('type:MX · zone:example.com · ip:192.0.2') }}</span>

        <span aria-live="polite">{{ $tChoice(':count result|:count results', items.length) }} · {{ isMac ? '⌘K' : 'Ctrl K' }}</span>
      </div>
    </div>
  </dialog>
</template>
