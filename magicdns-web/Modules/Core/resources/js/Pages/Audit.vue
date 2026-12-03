<script setup lang="ts">
import { Head, Link, router } from '@inertiajs/vue3';
import { watchDebounced } from '@vueuse/core';
import { ArrowRight, ChevronDown, Download, RefreshCw, RotateCcw, Search, ShieldAlert, ShieldCheck } from 'lucide-vue-next';
import { computed, reactive, ref } from 'vue';
import LogsTabs from '@/Components/LogsTabs.vue';
import AppLayout from '@/Layouts/AppLayout.vue';

interface Change { field: string | null; old: unknown; new: unknown }
interface Entry {
    id: string;
    log_name: string | null;
    description: string;
    event: string | null;
    subject: { type: string; id: string | null } | null;
    causer: { id: string; name: string | null } | null;
    changes: Change[];
    properties: Record<string, unknown>;
    created_at: string | null;
}
type Filters = Partial<Record<'causer' | 'subject_type' | 'event' | 'description' | 'from' | 'to', string>>;

const props = defineProps<{
    entries: { data: Entry[]; meta: { links: { url: string | null; label: string; active: boolean }[]; total: number; last_page: number } };
    filters: Filters;
    users: { id: string; name: string }[];
    subjectTypes: string[];
    /** Last hash-chain verification (cached server-side, magicdns:audit:verify refreshes it). */
    chain: { ok: boolean; broken: number; checked_at: string };
}>();

// Dates: the day inputs map to [00:00, 23:59:59] local time, sent as ISO-8601.
const day = (iso?: string) => (iso ? iso.slice(0, 10) : '');
const form = reactive({ causer: '', subject_type: '', event: '', description: '', ...props.filters, from: day(props.filters.from), to: day(props.filters.to) });
const currentFilter = () =>
    Object.fromEntries(
        Object.entries({
            ...form,
            from: form.from ? new Date(`${form.from}T00:00:00`).toISOString() : '',
            to: form.to ? new Date(`${form.to}T23:59:59`).toISOString() : '',
        }).filter(([, v]) => v),
    );
const apply = () => {
    const filter = currentFilter();
    router.get('/audit', Object.keys(filter).length ? { filter } : {}, { preserveState: true, preserveScroll: true, replace: true });
};
const exportUrl = computed(() => `/audit/export?${new URLSearchParams(Object.entries(currentFilter()).map(([k, v]) => [`filter[${k}]`, String(v)]))}`);
watchDebounced(() => ({ ...form }), apply, { debounce: 300, deep: true });
const clear = () => Object.assign(form, { causer: '', subject_type: '', event: '', description: '', from: '', to: '' });

const open = ref<string | null>(null);
const toggle = (id: string) => (open.value = open.value === id ? null : id);

const show = (value: unknown) => (value === null || value === undefined || value === '' ? '—' : typeof value === 'object' ? JSON.stringify(value) : String(value));
const time = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '—');
const eventClass: Record<string, string> = { created: 'badge-success', updated: 'badge-info', deleted: 'badge-error' };
const hasDetails = (e: Entry) => e.changes.length > 0 || Object.keys(e.properties).length > 0;
</script>

<template>
  <Head :title="$t('Audit')" />
  <AppLayout :title="$t('Audit')">
    <LogsTabs current="/audit" />
    <form class="card border-base-300 mb-4 border p-3" :aria-label="$t('Filters')" @submit.prevent="apply">
      <div class="grid gap-2 sm:grid-cols-2 lg:grid-cols-6">
        <label class="input input-sm flex items-center gap-2 lg:col-span-2">
          <Search class="size-4 shrink-0 opacity-60" :stroke-width="1.5" />
          <input v-model="form.description" type="search" class="grow" :placeholder="$t('Action (description)')" :aria-label="$t('Action (description)')" />
        </label>
        <select v-model="form.causer" class="select select-sm" :aria-label="$t('User')">
          <option value="">{{ $t('All users') }}</option>
          <option v-for="u in users" :key="u.id" :value="u.id">{{ u.name }}</option>
        </select>
        <select v-model="form.subject_type" class="select select-sm" :aria-label="$t('Object type')">
          <option value="">{{ $t('All object types') }}</option>
          <option v-for="t in subjectTypes" :key="t" :value="t">{{ t }}</option>
        </select>
        <select v-model="form.event" class="select select-sm" :aria-label="$t('Event')">
          <option value="">{{ $t('All events') }}</option>
          <option v-for="e in ['created', 'updated', 'deleted']" :key="e" :value="e">{{ $t(`audit.event.${e}`) }}</option>
        </select>
        <button type="button" class="btn btn-text btn-sm" @click="clear"><RotateCcw class="size-4" :stroke-width="1.5" /> {{ $t('Clear filters') }}</button>
        <label class="flex items-center gap-2 text-xs lg:col-span-2">
          <span class="text-base-content/60 w-8 shrink-0">{{ $t('From') }}</span>
          <input v-model="form.from" type="date" class="input input-sm w-full font-mono" />
        </label>
        <label class="flex items-center gap-2 text-xs lg:col-span-2">
          <span class="text-base-content/60 w-8 shrink-0">{{ $t('To') }}</span>
          <input v-model="form.to" type="date" class="input input-sm w-full font-mono" />
        </label>
      </div>
    </form>

    <div class="mb-2 flex flex-wrap items-center gap-2">
      <p class="text-base-content/60 text-xs" role="status">{{ $tChoice(':count entry|:count entries', entries.meta.total, { count: entries.meta.total.toLocaleString() }) }}</p>
      <span class="badge badge-soft badge-sm gap-1" :class="chain.ok ? 'badge-success' : 'badge-error'" :title="$t('Checked :date', { date: time(chain.checked_at) })">
        <component :is="chain.ok ? ShieldCheck : ShieldAlert" class="size-3.5" :stroke-width="1.5" aria-hidden="true" />
        {{ chain.ok ? $t('Chain intact') : $t('Chain broken in :count rows', { count: String(chain.broken) }) }}
      </span>
      <Link href="/audit/verify" method="post" as="button" preserve-scroll class="btn btn-text btn-xs"><RefreshCw class="size-3.5" :stroke-width="1.5" /> {{ $t('Verify now') }}</Link>
      <a :href="exportUrl" class="btn btn-soft btn-xs ml-auto" download><Download class="size-3.5" :stroke-width="1.5" /> {{ $t('Export CSV') }}</a>
    </div>

    <ul class="card border-base-300 divide-base-300 divide-y border">
      <li v-for="entry in entries.data" :key="entry.id">
        <button
          type="button"
          class="hover:bg-base-200/60 flex w-full flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 text-left text-sm disabled:cursor-default"
          :aria-expanded="hasDetails(entry) ? open === entry.id : undefined"
          :disabled="!hasDetails(entry)"
          @click="toggle(entry.id)"
        >
          <time class="text-base-content/60 w-full shrink-0 font-mono text-xs sm:w-40" :datetime="entry.created_at ?? undefined">{{ time(entry.created_at) }}</time>
          <span class="flex min-w-0 flex-1 flex-wrap items-center gap-2">
            <!-- Model events log their event name as description: the badge alone says it, translated. -->
            <span v-if="entry.description !== entry.event" class="font-medium">{{ entry.description }}</span>
            <span v-if="entry.event" class="badge badge-soft badge-sm" :class="eventClass[entry.event] ?? ''">{{ $t(`audit.event.${entry.event}`) }}</span>
          </span>
          <span v-if="entry.subject" class="badge badge-soft badge-sm max-w-full gap-1">
            {{ entry.subject.type }}<span v-if="entry.subject.id" class="font-mono opacity-60">…{{ entry.subject.id.slice(-6) }}</span>
          </span>
          <span class="text-base-content/70 text-xs">{{ entry.causer?.name ?? $t('System') }}</span>
          <ChevronDown v-if="hasDetails(entry)" class="size-4 shrink-0 opacity-50 transition-transform" :class="{ 'rotate-180': open === entry.id }" :stroke-width="1.5" />
        </button>

        <div v-if="open === entry.id" class="bg-base-200/50 space-y-3 px-4 py-3 text-xs">
          <!-- Stacked on phones, two columns from sm: no table to scroll sideways. -->
          <ul v-if="entry.changes.length" class="divide-base-300 divide-y" :aria-label="$t('Changes')">
            <li v-for="(change, i) in entry.changes" :key="i" class="gap-3 py-1.5 sm:grid sm:grid-cols-[10rem_1fr]">
              <span class="text-base-content/60 block">{{ change.field ?? $t('value') }}</span>
              <span class="flex flex-wrap items-baseline gap-x-2 font-mono">
                <span class="text-error break-all"><span class="sr-only">{{ $t('Old') }}: </span>{{ show(change.old) }}</span>
                <ArrowRight class="size-3 shrink-0 self-center opacity-50" :stroke-width="1.5" aria-hidden="true" />
                <span class="text-success break-all"><span class="sr-only">{{ $t('New') }}: </span>{{ show(change.new) }}</span>
              </span>
            </li>
          </ul>
          <dl v-if="Object.keys(entry.properties).length" class="grid gap-x-6 gap-y-1 sm:grid-cols-[auto_1fr]">
            <template v-for="(value, key) in entry.properties" :key="key">
              <dt class="text-base-content/60">{{ key }}</dt><dd class="break-all font-mono">{{ show(value) }}</dd>
            </template>
          </dl>
          <p v-if="entry.subject?.id" class="text-base-content/50 font-mono">{{ entry.subject.type }} {{ entry.subject.id }}</p>
        </div>
      </li>
      <li v-if="!entries.data.length" class="text-base-content/60 px-4 py-8 text-center text-sm">{{ $t('No audit entries match these filters.') }}</li>
    </ul>

    <nav v-if="entries.meta.last_page > 1" class="mt-3 flex flex-wrap gap-1" :aria-label="$t('Pagination')">
      <Link
        v-for="link in entries.meta.links"
        :key="link.label"
        :href="link.url ?? ''"
        class="btn btn-sm"
        :class="{ 'btn-primary': link.active, 'btn-disabled': !link.url }"
        preserve-state
        preserve-scroll
        v-html="link.label"
      />
    </nav>
  </AppLayout>
</template>
