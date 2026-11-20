<script setup lang="ts">
import { router, useForm } from '@inertiajs/vue3';
import { onKeyStroke } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { ArrowDown, ArrowUp, CalendarClock, EyeOff, GripVertical, Pencil, Plus, ShieldCheck, Trash2, X } from 'lucide-vue-next';
import { ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import { DAYS, blockModeLabels, fieldError, logModeLabels, lines, type BlocklistRow, type DayKey, type PolicyRow, type TimeWindow } from '../filteringTypes';

const props = defineProps<{
    policies: PolicyRow[];
    blocklists: BlocklistRow[];
    services: { key: string; name: string }[];
    timezones: string[];
    blockModes: string[];
    logModes: string[];
    canManage: boolean;
}>();

const options = { preserveScroll: true };
const dayLabels: Record<DayKey, string> = { mon: 'Mon', tue: 'Tue', wed: 'Wed', thu: 'Thu', fri: 'Fri', sat: 'Sat', sun: 'Sun' };
const listName = (id: string) => props.blocklists.find((b) => b.id === id)?.name ?? id;
const targets = (p: PolicyRow) => [...p.target_cidrs_v4, ...p.target_cidrs_v6, ...p.target_macs, ...p.target_client_ids];

// Priority order: drag-and-drop, or the arrow buttons for keyboard users.
const dragIndex = ref<number | null>(null);
const saveOrder = (ids: string[]) => router.put('/filtering/policies/order', { ids }, options);
const move = (from: number, to: number) => {
    if (to < 0 || to >= props.policies.length || from === to) return;
    const ids = props.policies.map((p) => p.id);
    ids.splice(to, 0, ...ids.splice(from, 1));
    saveOrder(ids);
};
const onDrop = (to: number) => {
    if (dragIndex.value !== null) move(dragIndex.value, to);
    dragIndex.value = null;
};

const emptyDays = (): Record<DayKey, TimeWindow[]> => ({ mon: [], tue: [], wed: [], thu: [], fri: [], sat: [], sun: [] });
// <input type="time"> cannot show 24:00: the end of the day is edited as 00:00 (the server maps it back).
const toInputDays = (days: Partial<Record<DayKey, TimeWindow[]>>) =>
    Object.fromEntries(
        Object.entries(days).map(([day, windows]) => [day, windows.map(([from, to]): TimeWindow => [from, to === '24:00' ? '00:00' : to])]),
    ) as Partial<Record<DayKey, TimeWindow[]>>;
const browserTimezone =Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
const blank = () => ({
    name: '',
    enabled: true,
    cidrs_v4: '',
    cidrs_v6: '',
    macs: '',
    client_ids: '',
    block_mode: 'zero_ip',
    custom_block_ipv4: '',
    custom_block_ipv6: '',
    safe_search_enabled: false,
    blocked_services: [] as string[],
    blocklist_ids: [] as string[],
    scheduled: false,
    timezone: browserTimezone,
    days: emptyDays(),
    log_mode: 'full',
});

const drawerOpen = ref(false);
const editing = ref<PolicyRow | null>(null);
const form = useForm(blank());
const openForm = (row: PolicyRow | null) => {
    editing.value = row;
    form.defaults(
        row
            ? {
                  name: row.name,
                  enabled: row.enabled,
                  cidrs_v4: row.target_cidrs_v4.join('\n'),
                  cidrs_v6: row.target_cidrs_v6.join('\n'),
                  macs: row.target_macs.join('\n'),
                  client_ids: row.target_client_ids.join('\n'),
                  block_mode: row.block_mode,
                  custom_block_ipv4: row.custom_block_ipv4 ?? '',
                  custom_block_ipv6: row.custom_block_ipv6 ?? '',
                  safe_search_enabled: row.safe_search_enabled,
                  blocked_services: [...row.blocked_services],
                  blocklist_ids: [...row.blocklist_ids],
                  scheduled: row.schedule !== null,
                  timezone: row.schedule?.timezone ?? browserTimezone,
                  days: { ...emptyDays(), ...toInputDays(row.schedule?.days ?? {}) },
                  log_mode: row.log_mode,
              }
            : blank(),
    );
    form.reset();
    form.clearErrors();
    drawerOpen.value = true;
};
onKeyStroke('Escape', () => (drawerOpen.value = false));

const addWindow = (day: DayKey) => form.days[day].push(['08:00', '18:00']);
const removeWindow = (day: DayKey, i: number) => form.days[day].splice(i, 1);

const save = () => {
    form.transform((d) => ({
        name: d.name,
        enabled: d.enabled,
        target_cidrs_v4: lines(d.cidrs_v4),
        target_cidrs_v6: lines(d.cidrs_v6),
        target_macs: lines(d.macs),
        target_client_ids: lines(d.client_ids),
        block_mode: d.block_mode,
        custom_block_ipv4: d.custom_block_ipv4 || null,
        custom_block_ipv6: d.custom_block_ipv6 || null,
        safe_search_enabled: d.safe_search_enabled,
        blocked_services: d.blocked_services,
        blocklist_ids: d.blocklist_ids,
        schedule: d.scheduled ? { timezone: d.timezone, days: d.days } : null,
        log_mode: d.log_mode,
    }));
    const done = { ...options, onSuccess: () => (drawerOpen.value = false) };
    if (editing.value) form.put(`/filtering/policies/${editing.value.id}`, done);
    else form.post('/filtering/policies', done);
};

const remove = (row: PolicyRow) => {
    if (confirm(trans('Delete policy :name and its rules?', { name: row.name }))) router.delete(`/filtering/policies/${row.id}`, options);
};
const scheduleError = (day: DayKey) => (form.errors as Record<string, string | undefined>)[`schedule.days.${day}`];
</script>

<template>
  <div>
    <div class="mb-4 flex flex-wrap items-center gap-2">
      <p class="text-base-content/70 text-sm">{{ $t('The first enabled policy matching the client wins. Drag to change the order.') }}</p>
      <button v-if="canManage" class="btn btn-primary btn-sm ml-auto" @click="openForm(null)">
        <Plus class="size-4" :stroke-width="1.5" /> {{ $t('New policy') }}
      </button>
    </div>

    <ol class="space-y-2">
      <li
        v-for="(policy, index) in policies"
        :key="policy.id"
        class="card border-base-300 flex flex-row items-center gap-3 border p-3"
        :class="{ 'opacity-50': dragIndex === index, 'opacity-70': !policy.enabled }"
        :draggable="canManage"
        @dragstart="dragIndex = index"
        @dragend="dragIndex = null"
        @dragover.prevent
        @drop.prevent="onDrop(index)"
      >
        <GripVertical v-if="canManage" class="text-base-content/40 size-4 shrink-0 cursor-grab" :stroke-width="1.5" aria-hidden="true" />
        <span class="text-base-content/60 w-8 shrink-0 font-mono text-xs">{{ policy.priority }}</span>
        <div class="min-w-0 flex-1">
          <p class="flex flex-wrap items-center gap-2 font-medium">
            {{ policy.name }}
            <span v-if="!policy.enabled" class="badge badge-soft badge-sm">{{ $t('Disabled') }}</span>
            <span class="badge badge-soft badge-sm">{{ $t(blockModeLabels[policy.block_mode] ?? policy.block_mode) }}</span>
            <span v-if="policy.safe_search_enabled" class="badge badge-soft badge-info badge-sm"><ShieldCheck class="size-3" :stroke-width="1.5" /> Safe Search</span>
            <span v-if="policy.schedule" class="badge badge-soft badge-sm"><CalendarClock class="size-3" :stroke-width="1.5" /> {{ policy.schedule.timezone }}</span>
            <span v-if="policy.log_mode !== 'full'" class="badge badge-soft badge-sm"><EyeOff class="size-3" :stroke-width="1.5" /> {{ $t(logModeLabels[policy.log_mode] ?? policy.log_mode) }}</span>
          </p>
          <p class="text-base-content/60 truncate font-mono text-xs">{{ targets(policy).join(' · ') || $t('All clients') }}</p>
          <p v-if="policy.blocklist_ids.length || policy.blocked_services.length" class="text-base-content/60 truncate text-xs">
            {{ [...policy.blocklist_ids.map(listName), ...policy.blocked_services].join(' · ') }}
          </p>
        </div>
        <div v-if="canManage" class="flex shrink-0 items-center">
          <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Move up')" :disabled="index === 0" @click="move(index, index - 1)">
            <ArrowUp class="size-4" :stroke-width="1.5" />
          </button>
          <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Move down')" :disabled="index === policies.length - 1" @click="move(index, index + 1)">
            <ArrowDown class="size-4" :stroke-width="1.5" />
          </button>
          <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="openForm(policy)">
            <Pencil class="size-4" :stroke-width="1.5" />
          </button>
          <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" @click="remove(policy)">
            <Trash2 class="size-4" :stroke-width="1.5" />
          </button>
        </div>
      </li>
      <li v-if="!policies.length" class="card border-base-300 text-base-content/60 border p-8 text-center text-sm">
        {{ $t('No policies yet: only global rules apply.') }}
      </li>
    </ol>

    <div v-if="drawerOpen" class="fixed inset-0 z-40 bg-black/30" @click="drawerOpen = false" />
    <aside
      v-if="drawerOpen"
      class="bg-base-100 border-base-300 fixed inset-y-0 right-0 z-50 w-full max-w-xl overflow-y-auto border-l p-5 shadow-xl"
      role="dialog"
      :aria-label="editing ? $t('Edit policy') : $t('New policy')"
    >
      <form class="space-y-4" @submit.prevent="save">
        <div class="flex items-center gap-2">
          <h2 class="text-lg font-semibold">{{ editing ? $t('Edit policy') : $t('New policy') }}</h2>
          <button type="button" class="btn btn-text btn-sm btn-square ml-auto" :aria-label="$t('Close')" @click="drawerOpen = false">
            <X class="size-4" :stroke-width="1.5" />
          </button>
        </div>

        <FormField id="pol-name" :label="$t('Name')" :error="form.errors.name">
          <input id="pol-name" v-model="form.name" class="input w-full" :class="{ 'is-invalid': form.errors.name }" required maxlength="120" />
        </FormField>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="form.enabled" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Enabled') }}
        </label>

        <fieldset class="space-y-3">
          <legend class="mb-1 text-sm font-semibold">{{ $t('Clients') }}</legend>
          <p class="text-base-content/60 text-xs">{{ $t('No targets = all clients. One entry per line.') }}</p>
          <div class="grid gap-3 sm:grid-cols-2">
            <FormField id="pol-v4" :label="$t('IPv4 CIDRs')" :error="fieldError(form.errors, 'target_cidrs_v4')">
              <textarea id="pol-v4" v-model="form.cidrs_v4" rows="3" class="textarea w-full font-mono text-sm" :class="{ 'is-invalid': fieldError(form.errors, 'target_cidrs_v4') }" placeholder="192.168.10.0/24" />
            </FormField>
            <FormField id="pol-v6" :label="$t('IPv6 CIDRs')" :error="fieldError(form.errors, 'target_cidrs_v6')">
              <textarea id="pol-v6" v-model="form.cidrs_v6" rows="3" class="textarea w-full font-mono text-sm" :class="{ 'is-invalid': fieldError(form.errors, 'target_cidrs_v6') }" placeholder="2001:db8:10::/48" />
            </FormField>
          </div>
          <FormField id="pol-macs" :label="$t('MAC addresses')" :error="fieldError(form.errors, 'target_macs')">
            <textarea id="pol-macs" v-model="form.macs" rows="2" class="textarea w-full font-mono text-sm" :class="{ 'is-invalid': fieldError(form.errors, 'target_macs') }" placeholder="aa:bb:cc:dd:ee:ff" />
          </FormField>
          <FormField id="pol-client-ids" :label="$t('Client IDs (DoH/DoT/DoQ)')" :error="fieldError(form.errors, 'target_client_ids')">
            <textarea id="pol-client-ids" v-model="form.client_ids" rows="2" class="textarea w-full font-mono text-sm" :class="{ 'is-invalid': fieldError(form.errors, 'target_client_ids') }" placeholder="kids-tablet" />
          </FormField>
          <p class="text-base-content/60 text-xs">{{ $t('Client ID: /dns-query/ID (DoH) or the first SNI label ID.dns.example (DoT/DoQ); a-z, 0-9 and hyphen.') }}</p>
        </fieldset>

        <fieldset>
          <legend class="mb-1 text-sm font-semibold">{{ $t('Blocklists') }}</legend>
          <div class="grid gap-1 sm:grid-cols-2">
            <label v-for="list in blocklists" :key="list.id" class="flex items-center gap-2 text-sm">
              <input v-model="form.blocklist_ids" type="checkbox" class="checkbox checkbox-sm" :value="list.id" />
              <span class="truncate">{{ list.name }}</span>
              <span v-if="!list.enabled" class="text-base-content/50 text-xs">({{ $t('disabled') }})</span>
            </label>
          </div>
          <p v-if="!blocklists.length" class="text-base-content/60 text-sm">{{ $t('No blocklists yet.') }}</p>
          <p v-if="fieldError(form.errors, 'blocklist_ids')" class="text-error mt-1 text-xs" role="alert">{{ fieldError(form.errors, 'blocklist_ids') }}</p>
        </fieldset>

        <fieldset class="space-y-3">
          <legend class="mb-1 text-sm font-semibold">{{ $t('Block answer') }}</legend>
          <FormField id="pol-mode" :label="$t('Block mode')" :error="form.errors.block_mode">
            <select id="pol-mode" v-model="form.block_mode" class="select w-full">
              <option v-for="mode in blockModes" :key="mode" :value="mode">{{ $t(blockModeLabels[mode] ?? mode) }}</option>
            </select>
          </FormField>
          <div v-if="form.block_mode === 'custom_ip'" class="grid gap-3 sm:grid-cols-2">
            <FormField id="pol-ip4" :label="$t('Custom IPv4')" :error="form.errors.custom_block_ipv4">
              <input id="pol-ip4" v-model="form.custom_block_ipv4" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.custom_block_ipv4 }" placeholder="10.0.0.1" />
            </FormField>
            <FormField id="pol-ip6" :label="$t('Custom IPv6')" :error="form.errors.custom_block_ipv6">
              <input id="pol-ip6" v-model="form.custom_block_ipv6" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.custom_block_ipv6 }" placeholder="2001:db8::1" />
            </FormField>
          </div>
          <label class="flex items-center gap-2 text-sm">
            <input v-model="form.safe_search_enabled" type="checkbox" class="switch switch-primary switch-sm" />
            {{ $t('Safe Search (Google, Bing, YouTube, DuckDuckGo)') }}
          </label>
        </fieldset>

        <fieldset>
          <legend class="mb-1 text-sm font-semibold">{{ $t('Blocked services') }}</legend>
          <div class="grid grid-cols-2 gap-1 sm:grid-cols-3">
            <label v-for="service in services" :key="service.key" class="flex items-center gap-2 text-sm">
              <input v-model="form.blocked_services" type="checkbox" class="checkbox checkbox-sm" :value="service.key" /> {{ service.name }}
            </label>
          </div>
          <p v-if="fieldError(form.errors, 'blocked_services')" class="text-error mt-1 text-xs" role="alert">{{ fieldError(form.errors, 'blocked_services') }}</p>
        </fieldset>

        <fieldset>
          <legend class="mb-1 text-sm font-semibold">{{ $t('Query logs') }}</legend>
          <FormField id="pol-log" :label="$t('Client IP in query logs')" :error="form.errors.log_mode">
            <select id="pol-log" v-model="form.log_mode" class="select w-full">
              <option v-for="mode in logModes" :key="mode" :value="mode">{{ $t(logModeLabels[mode] ?? mode) }}</option>
            </select>
          </FormField>
        </fieldset>

        <fieldset class="space-y-3">
          <legend class="mb-1 text-sm font-semibold">{{ $t('Weekly schedule') }}</legend>
          <label class="flex items-center gap-2 text-sm">
            <input v-model="form.scheduled" type="checkbox" class="switch switch-primary switch-sm" />
            {{ $t('Active only within time windows') }}
          </label>
          <template v-if="form.scheduled">
            <FormField id="pol-tz" :label="$t('Time zone')" :error="(form.errors as Record<string, string | undefined>)['schedule.timezone']">
              <select id="pol-tz" v-model="form.timezone" class="select w-full">
                <option v-for="tz in timezones" :key="tz" :value="tz">{{ tz }}</option>
              </select>
            </FormField>
            <p v-if="(form.errors as Record<string, string | undefined>).schedule" class="text-error text-xs" role="alert">{{ (form.errors as Record<string, string | undefined>).schedule }}</p>
            <div v-for="day in DAYS" :key="day" class="border-base-300 flex flex-wrap items-center gap-2 border-b pb-2">
              <span class="w-10 text-sm font-medium">{{ $t(dayLabels[day]) }}</span>
              <span v-for="(win, i) in form.days[day]" :key="i" class="flex items-center gap-1">
                <input v-model="win[0]" type="time" class="input input-sm w-28 font-mono" :aria-label="$t('Start')" required />
                <span class="text-base-content/50">–</span>
                <input v-model="win[1]" type="time" class="input input-sm w-28 font-mono" :aria-label="$t('End')" required />
                <button type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('Remove window')" @click="removeWindow(day, i)">
                  <X class="size-4" :stroke-width="1.5" />
                </button>
              </span>
              <button type="button" class="btn btn-text btn-xs" @click="addWindow(day)"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('Window') }}</button>
              <p v-if="scheduleError(day)" class="text-error w-full text-xs" role="alert">{{ scheduleError(day) }}</p>
            </div>
          </template>
        </fieldset>

        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="drawerOpen = false">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </aside>
  </div>
</template>
