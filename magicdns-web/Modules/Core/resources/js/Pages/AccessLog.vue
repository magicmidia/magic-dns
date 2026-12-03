<script setup lang="ts">
import { Head, router } from '@inertiajs/vue3';
import { watchDebounced } from '@vueuse/core';
import { ChevronRight, Download, RotateCcw, Search } from 'lucide-vue-next';
import { computed, reactive } from 'vue';
import LogsTabs from '@/Components/LogsTabs.vue';
import AppLayout from '@/Layouts/AppLayout.vue';

interface AccessEvent {
    id: string;
    user_id: string | null;
    email: string | null;
    event: string;
    ip: string | null;
    network: string;
    country: string | null;
    user_agent: string | null;
    result: 'success' | 'failure';
    created_at: string;
}
type Filters = Record<'user_id' | 'event' | 'result' | 'q' | 'from' | 'to', string | null>;

const props = defineProps<{ events: AccessEvent[]; nextCursor: string | null; filters: Filters; eventTypes: string[]; users: { id: string; name: string }[] }>();

// Dates: the day inputs map to [00:00, 23:59:59] local time, sent as ISO-8601.
const day = (iso: string | null) => (iso ? iso.slice(0, 10) : '');
const form = reactive({ user_id: props.filters.user_id ?? '', event: props.filters.event ?? '', result: props.filters.result ?? '', q: props.filters.q ?? '', from: day(props.filters.from), to: day(props.filters.to) });
const query = computed(() =>
    Object.fromEntries(
        Object.entries({
            ...form,
            from: form.from ? new Date(`${form.from}T00:00:00`).toISOString() : '',
            to: form.to ? new Date(`${form.to}T23:59:59`).toISOString() : '',
        }).filter(([, v]) => v),
    ),
);
const apply = () => router.get('/access-log', query.value, { preserveState: true, preserveScroll: true, replace: true });
watchDebounced(() => ({ ...form }), apply, { debounce: 300, deep: true });
const clear = () => Object.assign(form, { user_id: '', event: '', result: '', q: '', from: '', to: '' });
const exportUrl = computed(() => `/access-log/export?${new URLSearchParams(query.value)}`);
const onFirstPage = computed(() => !new URLSearchParams(window.location.search).has('cursor'));
const next = () => router.get('/access-log', { ...query.value, cursor: props.nextCursor }, { preserveState: true });

const time = (iso: string) => new Date(iso).toLocaleString();
</script>

<template>
  <Head :title="$t('Panel access')" />
  <AppLayout :title="$t('Panel access')">
    <LogsTabs current="/access-log" />

    <form class="card border-base-300 mb-4 border p-3" :aria-label="$t('Filters')" @submit.prevent="apply">
      <div class="grid gap-2 sm:grid-cols-2 lg:grid-cols-7">
        <label class="input input-sm flex items-center gap-2 lg:col-span-2">
          <Search class="size-4 shrink-0 opacity-60" :stroke-width="1.5" />
          <span class="sr-only">{{ $t('E-mail or IP') }}</span>
          <input v-model="form.q" type="search" class="grow" :placeholder="$t('E-mail or IP')" />
        </label>
        <select v-model="form.user_id" class="select select-sm" :aria-label="$t('User')">
          <option value="">{{ $t('All users') }}</option>
          <option v-for="u in users" :key="u.id" :value="u.id">{{ u.name }}</option>
        </select>
        <select v-model="form.event" class="select select-sm" :aria-label="$t('Event')">
          <option value="">{{ $t('All events') }}</option>
          <option v-for="e in eventTypes" :key="e" :value="e">{{ $t(`login.event.${e}`) }}</option>
        </select>
        <select v-model="form.result" class="select select-sm" :aria-label="$t('Result')">
          <option value="">{{ $t('All results') }}</option>
          <option value="success">{{ $t('Success') }}</option>
          <option value="failure">{{ $t('Failure') }}</option>
        </select>
        <input v-model="form.from" type="date" class="input input-sm" :aria-label="$t('From')" />
        <input v-model="form.to" type="date" class="input input-sm" :aria-label="$t('To')" />
      </div>
      <div class="mt-2 flex flex-wrap items-center gap-2">
        <button type="button" class="btn btn-text btn-xs" @click="clear"><RotateCcw class="size-3.5" :stroke-width="1.5" /> {{ $t('Clear filters') }}</button>
        <a :href="exportUrl" class="btn btn-soft btn-xs ml-auto" download><Download class="size-3.5" :stroke-width="1.5" /> {{ $t('Export CSV') }}</a>
      </div>
    </form>

    <div class="card border-base-300 overflow-x-auto border">
      <table class="table-sm table">
        <thead>
          <tr>
            <th>{{ $t('When') }}</th>
            <th>{{ $t('User') }}</th>
            <th>{{ $t('Event') }}</th>
            <th>{{ $t('Result') }}</th>
            <th>IP</th>
            <th>{{ $t('Network') }}</th>
            <th>{{ $t('Browser') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="e in events" :key="e.id">
            <td class="whitespace-nowrap text-xs">{{ time(e.created_at) }}</td>
            <td class="max-w-56 truncate" :title="e.email ?? undefined">{{ e.email || '—' }}</td>
            <td>{{ $t(`login.event.${e.event}`) }}</td>
            <td>
              <span class="badge badge-soft badge-sm" :class="e.result === 'success' ? 'badge-success' : 'badge-error'">
                {{ e.result === 'success' ? $t('Success') : $t('Failure') }}
              </span>
            </td>
            <td class="font-mono text-xs">{{ e.ip ?? '—' }}</td>
            <td class="text-xs">{{ $t(`network.${e.network}`) }}<span v-if="e.country" class="text-base-content/60"> · {{ e.country }}</span></td>
            <td class="max-w-64 truncate text-xs" :title="e.user_agent ?? undefined">{{ e.user_agent || '—' }}</td>
          </tr>
          <tr v-if="!events.length">
            <td colspan="7" class="text-base-content/60 py-8 text-center">{{ $t('No panel access matches these filters.') }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="mt-3 flex justify-end gap-2">
      <button v-if="!onFirstPage" type="button" class="btn btn-text btn-sm" @click="apply">{{ $t('First page') }}</button>
      <button v-if="nextCursor" type="button" class="btn btn-soft btn-sm" @click="next">{{ $t('Older') }} <ChevronRight class="size-4" :stroke-width="1.5" /></button>
    </div>
  </AppLayout>
</template>
