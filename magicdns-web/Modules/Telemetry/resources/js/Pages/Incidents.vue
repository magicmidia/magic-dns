<script setup lang="ts">
import { Head, router, useForm, usePoll } from '@inertiajs/vue3';
import { useIntervalFn } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { Ban, Check, CheckCheck, MessageSquare, RefreshCw, ScrollText } from 'lucide-vue-next';
import { computed, nextTick, ref, watch } from 'vue';
import FormField from '@/Components/FormField.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import IncidentTabs from '../Components/IncidentTabs.vue';
import { categoryIcon, categoryLabels, relativeTime, severityBadge, statusBadge, type IncidentRow } from '../telemetryTypes';

const props = defineProps<{
    incidents: IncidentRow[];
    selected: IncidentRow | null;
    filters: { status: string; severity: string | null; category?: string | null };
    can: { manage: boolean; nodes: boolean; alerting: boolean };
}>();

// shortcut: the queue refreshes by polling every 15 s (detectors run once a minute anyway).
usePoll(15000, { only: ['incidents', 'selected'] });
const now = ref(Date.now());
useIntervalFn(() => (now.value = Date.now()), 30000);

const statuses = [
    { value: 'active', label: 'Active' },
    { value: 'open', label: 'Open' },
    { value: 'acknowledged', label: 'Acknowledged (ACK)' },
    { value: 'resolved', label: 'Resolved' },
    { value: 'all', label: 'All' },
];
const severities = ['crit', 'warn', 'info'];
const visit = (params: Record<string, string | null | undefined>, only?: string[]) =>
    router.get('/incidents', { status: props.filters.status, severity: props.filters.severity ?? undefined, category: props.filters.category ?? undefined, selected: props.selected?.id, ...params }, {
        preserveState: true,
        preserveScroll: true,
        replace: true,
        only,
    });
const setStatus = (status: string) => visit({ status }, ['incidents', 'filters']);
const setSeverity = (severity: string) => visit({ severity: props.filters.severity === severity ? undefined : severity }, ['incidents', 'filters']);
const setCategory = (event: Event) => visit({ category: (event.target as HTMLSelectElement).value || undefined }, ['incidents', 'filters']);

const detail = ref<HTMLElement | null>(null);
const select = (incident: IncidentRow) => visit({ selected: incident.id }, ['selected']);
watch(
    () => props.selected?.id,
    async (id) => {
        // Single-column (mobile): bring the detail into view after picking a card.
        if (id && window.matchMedia('(max-width: 1023px)').matches) {
            await nextTick();
            detail.value?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
    },
);

const options = { preserveScroll: true };
const act = (path: string) => props.selected && router.post(`/incidents/${props.selected.id}/${path}`, {}, { preserveScroll: true });
// Isolating asks for an optional reason (Q6); it lands on the node, the audit log and this timeline.
const isolateDialog = ref<HTMLDialogElement | null>(null);
const isolateForm = useForm({ reason: '' });
const isolate = () => {
    isolateForm.reset();
    isolateForm.clearErrors();
    isolateDialog.value?.showModal();
};
const confirmIsolate = () =>
    props.selected &&
    isolateForm
        .transform((d) => ({ reason: d.reason.trim() || null }))
        .post(`/incidents/${props.selected.id}/node/isolate`, { ...options, onSuccess: () => isolateDialog.value?.close() });
const resync = () => act('node/resync');

const resolving = ref(false);
const resolveForm = useForm({ note: '' });
const resolve = () =>
    props.selected &&
    resolveForm.post(`/incidents/${props.selected.id}/resolve`, { ...options, onSuccess: () => ((resolving.value = false), resolveForm.reset()) });

const commentForm = useForm({ message: '' });
const comment = () => props.selected && commentForm.post(`/incidents/${props.selected.id}/comments`, { ...options, onSuccess: () => commentForm.reset() });
watch(() => props.selected?.id, () => ((resolving.value = false), resolveForm.reset(), commentForm.reset()));

const eventLabels: Record<string, string> = {
    opened: 'Opened',
    escalated: 'Escalated',
    notified: 'Notified',
    notify_failed: 'Notification failed',
    acked: 'Acknowledged',
    resolved: 'Resolved',
    auto_resolved: 'Auto-resolved',
    comment: 'Comment',
    action: 'Action',
    isolated: 'Node isolated',
};
const eventDot: Record<string, string> = { opened: 'bg-error', escalated: 'bg-error', notify_failed: 'bg-warning', acked: 'bg-warning', resolved: 'bg-success', auto_resolved: 'bg-success', isolated: 'bg-error' };
const active = computed(() => props.selected !== null && props.selected.status !== 'resolved');
const formatTime = (iso: string) => new Date(iso).toLocaleString();
</script>

<template>
  <Head :title="$t('Incident Center')" />
  <AppLayout :title="$t('Incident Center')">
    <IncidentTabs current="incidents" :alerting="can.alerting" />

    <div class="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
      <section class="min-w-0 space-y-3" :aria-label="$t('Incident queue')">
        <div class="flex flex-wrap gap-1" role="group" :aria-label="$t('Status')">
          <button
            v-for="s in statuses"
            :key="s.value"
            class="btn btn-xs"
            :class="filters.status === s.value ? 'btn-primary' : 'btn-outline'"
            :aria-pressed="filters.status === s.value"
            @click="setStatus(s.value)"
          >
            {{ $t(s.label) }}
          </button>
        </div>
        <div class="flex flex-wrap gap-1" role="group" :aria-label="$t('Severity')">
          <button
            v-for="sev in severities"
            :key="sev"
            class="badge badge-sm cursor-pointer font-mono uppercase"
            :class="[severityBadge[sev], filters.severity === sev ? '' : 'badge-soft']"
            :aria-pressed="filters.severity === sev"
            @click="setSeverity(sev)"
          >
            {{ sev }}
          </button>
          <select class="select select-xs ml-auto w-auto max-w-56" :value="filters.category ?? ''" :aria-label="$t('Category')" @change="setCategory">
            <option value="">{{ $t('All categories') }}</option>
            <option v-for="(label, key) in categoryLabels" :key="key" :value="key">{{ $t(label) }}</option>
          </select>
        </div>

        <ul class="space-y-2">
          <li v-for="incident in incidents" :key="incident.id">
            <button
              class="card border-base-300 hover:border-primary/40 w-full border p-3 text-left transition-colors"
              :class="{ 'border-primary ring-primary/30 ring-1': selected?.id === incident.id }"
              :aria-current="selected?.id === incident.id"
              @click="select(incident)"
            >
              <span class="flex items-center gap-2">
                <span class="badge badge-sm font-mono uppercase" :class="severityBadge[incident.severity]">{{ incident.severity }}</span>
                <component :is="categoryIcon(incident.category)" class="text-base-content/60 size-4 shrink-0" :stroke-width="1.5" :aria-label="$t(categoryLabels[incident.category] ?? incident.category)" />
                <span class="min-w-0 flex-1 truncate text-sm font-medium">{{ incident.title }}</span>
                <span class="text-base-content/60 shrink-0 text-xs">{{ relativeTime(incident.created_at, now) }}</span>
              </span>
              <span class="text-base-content/60 mt-1 flex items-center gap-2 text-xs">
                <span class="badge badge-soft badge-xs" :class="statusBadge[incident.status]">{{ $t(`incident.${incident.status}`) }}</span>
                <span class="truncate font-mono">{{ [incident.node?.name, incident.zone?.name, incident.subject].filter(Boolean).join(' · ') || $t(categoryLabels[incident.category] ?? incident.category) }}</span>
                <span v-if="incident.occurrences > 1" class="ml-auto font-mono">×{{ incident.occurrences }}</span>
              </span>
            </button>
          </li>
          <li v-if="!incidents.length" class="card border-base-300 text-base-content/60 border p-8 text-center text-sm">{{ $t('No incidents here. All quiet.') }}</li>
        </ul>
      </section>

      <section ref="detail" class="min-w-0 scroll-mt-20" :aria-label="$t('Incident details')">
        <div v-if="!selected" class="card border-base-300 text-base-content/60 border p-8 text-center text-sm">{{ $t('Select an incident to see its timeline.') }}</div>

        <article v-else class="card border-base-300 space-y-4 border p-4">
          <header class="space-y-2">
            <div class="flex flex-wrap items-center gap-2">
              <span class="badge font-mono uppercase" :class="severityBadge[selected.severity]">{{ selected.severity }}</span>
              <span class="badge badge-soft" :class="statusBadge[selected.status]">{{ $t(`incident.${selected.status}`) }}</span>
              <span class="text-base-content/60 flex items-center gap-1 text-xs">
                <component :is="categoryIcon(selected.category)" class="size-3.5" :stroke-width="1.5" aria-hidden="true" />
                {{ $t(categoryLabels[selected.category] ?? selected.category) }}
              </span>
            </div>
            <h2 class="text-lg font-semibold">{{ selected.title }}</h2>
            <p v-if="selected.details" class="text-base-content/70 text-sm">{{ selected.details }}</p>
            <p class="text-base-content/60 text-xs">
              {{ $t('Opened :time', { time: formatTime(selected.created_at) }) }} · {{ $t('last seen :time', { time: relativeTime(selected.last_seen_at, now) }) }}
              <template v-if="selected.node"> · <span class="font-mono">{{ selected.node.name }}</span></template>
              <template v-if="selected.zone"> · <span class="font-mono">{{ selected.zone.name }}</span></template>
              <template v-if="selected.subject"> · {{ $t('Target') }} <span class="font-mono">{{ selected.subject }}</span></template>
            </p>

            <div v-if="can.manage && active" class="flex flex-wrap gap-2 pt-1">
              <button v-if="selected.status === 'open'" class="btn btn-primary btn-sm" @click="act('ack')"><Check class="size-4" :stroke-width="1.5" /> {{ $t('Acknowledge (ACK)') }}</button>
              <template v-if="selected.node && can.nodes">
                <button class="btn btn-outline btn-error btn-sm" @click="isolate"><Ban class="size-4" :stroke-width="1.5" /> {{ $t('Isolate node') }}</button>
                <button class="btn btn-outline btn-sm" @click="resync"><RefreshCw class="size-4" :stroke-width="1.5" /> {{ $t('Force sync') }}</button>
              </template>
              <button class="btn btn-outline btn-success btn-sm" :aria-expanded="resolving" @click="resolving = !resolving"><CheckCheck class="size-4" :stroke-width="1.5" /> {{ $t('Mark resolved') }}</button>
            </div>
            <form v-if="resolving" class="space-y-2" @submit.prevent="resolve">
              <label for="resolve-note" class="text-sm">{{ $t('Resolution note (optional)') }}</label>
              <textarea id="resolve-note" v-model="resolveForm.note" rows="2" maxlength="2000" class="textarea w-full text-sm" />
              <div class="flex justify-end gap-2">
                <button type="button" class="btn btn-text btn-sm" @click="resolving = false">{{ $t('Cancel') }}</button>
                <button type="submit" class="btn btn-success btn-sm" :disabled="resolveForm.processing">{{ $t('Resolve') }}</button>
              </div>
            </form>
          </header>

          <div>
            <h3 class="mb-2 text-sm font-semibold">{{ $t('Timeline') }}</h3>
            <ol class="border-base-300 ml-1.5 space-y-3 border-l pl-4">
              <li v-for="event in selected.events ?? []" :key="event.id" class="relative">
                <span class="absolute -left-[21px] top-1.5 size-2.5 rounded-full" :class="eventDot[event.type] ?? 'bg-base-content/40'" aria-hidden="true" />
                <p class="text-xs">
                  <time class="text-base-content/60 font-mono" :datetime="event.created_at">{{ formatTime(event.created_at) }}</time>
                  <span class="ml-2 font-medium">{{ $t(eventLabels[event.type] ?? event.type) }}</span>
                  <span v-if="event.user" class="text-base-content/60"> · {{ event.user }}</span>
                </p>
                <p v-if="event.message" class="text-base-content/80 whitespace-pre-line text-sm">{{ event.message }}</p>
              </li>
            </ol>
            <form v-if="can.manage" class="mt-3 flex gap-2" @submit.prevent="comment">
              <label for="incident-comment" class="sr-only">{{ $t('Comment') }}</label>
              <input id="incident-comment" v-model="commentForm.message" class="input input-sm flex-1" maxlength="2000" :placeholder="$t('Add a comment…')" required />
              <button class="btn btn-outline btn-sm" :disabled="commentForm.processing"><MessageSquare class="size-4" :stroke-width="1.5" /> {{ $t('Comment') }}</button>
            </form>
          </div>

          <div>
            <h3 class="mb-2 flex items-center gap-2 text-sm font-semibold"><ScrollText class="size-4" :stroke-width="1.5" /> {{ $t('Trace (last queries when opened)') }}</h3>
            <pre
              v-if="selected.trace_logs"
              class="bg-neutral text-neutral-content max-h-80 overflow-auto rounded-lg p-3 font-mono text-[11px] leading-5"
              tabindex="0"
              :aria-label="$t('Trace (last queries when opened)')"
            >{{ selected.trace_logs }}</pre>
            <p v-else class="text-base-content/60 text-sm">{{ $t('No queries were logged for this node/client in the 5 minutes before the incident.') }}</p>
          </div>
        </article>
      </section>
    </div>

    <dialog ref="isolateDialog" class="bg-base-100 text-base-content m-auto w-full max-w-md rounded-[13px] p-0 backdrop:bg-black/40" :aria-label="$t('Isolate node')">
      <form v-if="selected?.node" class="space-y-3 p-5" @submit.prevent="confirmIsolate">
        <h2 class="text-lg font-semibold">{{ $t('Isolate :name?', { name: selected.node.name ?? selected.node.id }) }}</h2>
        <p class="text-base-content/70 text-sm">{{ $t('The node stops receiving zones, filters and configuration until it is reactivated.') }}</p>
        <FormField id="incident-isolate-reason" :label="$t('Reason (optional)')" :error="isolateForm.errors.reason">
          <textarea id="incident-isolate-reason" v-model="isolateForm.reason" rows="3" maxlength="255" class="textarea w-full" :placeholder="$t('e.g. kernel maintenance')" />
        </FormField>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="isolateDialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-error btn-sm" :disabled="isolateForm.processing"><Ban class="size-4" :stroke-width="1.5" /> {{ $t('Isolate node') }}</button>
        </div>
      </form>
    </dialog>

  </AppLayout>
</template>
