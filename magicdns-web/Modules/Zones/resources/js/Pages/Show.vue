<script setup lang="ts">
import { Head, Link, router, useForm, usePage } from '@inertiajs/vue3';
import { useClipboard } from '@vueuse/core';
import { ArrowLeft, Copy, Download, Eye, EyeOff, Pencil, Plus, Save, Trash2, X } from 'lucide-vue-next';
import { computed, nextTick, onMounted, ref } from 'vue';
import { trans } from 'laravel-vue-i18n';
import VirtualList from '@/Components/VirtualList.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import DestinationsCard from '../Components/DestinationsCard.vue';
import DistributionCard from '../Components/DistributionCard.vue';
import DynamicUpdateCard, { type UpdateGrant } from '../Components/DynamicUpdateCard.vue';
import DnssecCard, { type DnssecKeyRow } from '../Components/DnssecCard.vue';
import ImportDialog from '../Components/ImportDialog.vue';
import RevisionHistory from '../Components/RevisionHistory.vue';
import TransferCard from '../Components/TransferCard.vue';
import SoaCard, { type Soa } from '../Components/SoaCard.vue';
import { contentHints, hasPriority, isValidContent, relativeName } from '../recordValidation';
import { displayType, zoneTypeLabels } from '../zoneTypes';

interface RecordRow {
    id: string;
    name: string;
    type: string;
    content: string;
    ttl: number;
    priority: number | null;
    disabled: boolean;
    comment: string | null;
    ptr: boolean;
    /** Zone in `manual` publishing (C34): change not published yet. */
    pending?: boolean;
}

const props = defineProps<{
    zone: {
        id: string;
        name: string;
        type: string;
        view: string;
        serial: number;
        forwarders: string[];
        dnssec_enabled: boolean;
        dnssec_algorithm: number;
        dnssec_denial: string;
        transfer_allow: string[];
        also_notify: string[];
        transfer_tsig_key_id: string | null;
        tsig_key_id: string | null;
        transfer_enabled?: boolean;
        /** Q10: empty = all clusters. */
        cluster_ids?: string[];
        in_catalog?: boolean;
        publish_mode?: 'auto' | 'manual';
    } & Soa;
    dnssec: { ds: string[]; keys: DnssecKeyRow[]; external: { node: string; ds: string[] }[] };
    tsigKeys: { id: string; name: string }[];
    nodeSerial: number | null;
    records: RecordRow[];
    recordTypes: string[];
    defaultTtl: number;
    revisions: { id: string; serial: number; diff_summary: { added: number; removed: number } | null; created_at: string }[];
    can: { manageRecords: boolean; manageZone: boolean };
    /** D13 / C3: RFC 2136 grants (native zones) and the global switch. */
    updateGrants?: UpdateGrant[];
    dynamicUpdateEnabled?: boolean;
}>();

const page = usePage();
// New TSIG key created with the zone (D10): the secret arrives once as flash data.
const createdKey = computed(() => (page.flash as Record<string, unknown> | undefined)?.tsigSecret as { name: string; algorithm: string; secret: string } | undefined);
const { copy, copied } = useClipboard();
const manual = computed(() => props.zone.publish_mode === 'manual');

// Forward/stub/slave zones only hold upstream destinations: no records here, no own SOA (docs/09, docs/12 §4).
const delegated = props.zone.type !== 'native';
const slave = props.zone.type === 'slave';
const typeFilter = ref('');
const editing = ref<string | null>(null);
const blank = () => ({ type: 'A', name: '', content: '', ttl: props.defaultTtl, priority: null as number | null, disabled: false, comment: '', ptr: false });
const form = useForm(blank());

const contentValid = computed(() => isValidContent(form.type, form.content));
const canSave = computed(() => contentValid.value && (!hasPriority(form.type) || form.priority !== null) && !form.processing);
const isAddress = computed(() => form.type === 'A' || form.type === 'AAAA');
// "Create PTR" without a covering reverse zone (docs/14 §3).
const warnings = ref<string[]>([]);
// Command Palette "New record" lands here with ?record=new.
const typeSelect = ref<HTMLSelectElement | null>(null);
onMounted(() => {
    if (new URLSearchParams(window.location.search).get('record') === 'new' && typeSelect.value) {
        typeSelect.value.scrollIntoView({ block: 'center' });
        typeSelect.value.focus();
    }
});
const visible = computed(() => props.records.filter((r) => !typeFilter.value || r.type === typeFilter.value));
const base = `/zones/${props.zone.id}/records`;

// Palette "Records" results land here with ?highlight=<record id> (D4).
const highlight = ref(new URLSearchParams(window.location.search).get('highlight'));
const list = ref<InstanceType<typeof VirtualList> | null>(null);
onMounted(async () => {
    const index = visible.value.findIndex((r) => r.id === highlight.value);
    if (index < 0) return;
    await nextTick();
    list.value?.scrollToIndex(index);
});

// Inline edit of content/TTL (D9): Enter saves (one revision), Esc cancels, the error stays in the cell.
const inline = ref<{ id: string; field: 'content' | 'ttl'; value: string; error: string | null; saving: boolean } | null>(null);
const startInline = async (r: RecordRow, field: 'content' | 'ttl') => {
    if (!props.can.manageRecords) return;
    inline.value = { id: r.id, field, value: String(r[field]), error: null, saving: false };
    await nextTick();
    document.getElementById(`inline-${r.id}-${field}`)?.focus();
};
const saveInline = (r: RecordRow) => {
    const edit = inline.value;
    if (!edit || edit.saving) return;
    const value = edit.field === 'ttl' ? Number(edit.value) : edit.value.trim();
    if (edit.field === 'ttl' && (!Number.isInteger(value) || (value as number) < 0)) return (edit.error = trans('Enter a TTL in seconds.'));
    if (edit.field === 'content' && !isValidContent(r.type, value as string)) return (edit.error = trans('Invalid content for :type.', { type: r.type }));
    edit.saving = true;
    router.put(
        `${base}/${r.id}`,
        { ...r, name: relativeName(r.name, props.zone.name), comment: r.comment ?? '', [edit.field]: value },
        {
            preserveScroll: true,
            onSuccess: () => (inline.value = null),
            onError: (errors) => {
                edit.error = errors[edit.field] ?? Object.values(errors)[0] ?? trans('Could not save.');
                edit.saving = false;
            },
        },
    );
};
const rowGrid = 'grid grid-cols-[minmax(7rem,1fr)_6rem_minmax(12rem,2.5fr)_5.5rem_6.5rem] items-start gap-2';

const reset = () => {
    editing.value = null;
    form.defaults(blank());
    form.reset();
    form.clearErrors();
};

const submit = () => {
    const options = {
        preserveScroll: true,
        onSuccess: reset,
        onFlash: (flash: Record<string, unknown>) => (warnings.value = (flash.recordWarnings as string[] | undefined) ?? []),
    };
    if (editing.value) form.put(`${base}/${editing.value}`, options);
    else form.post(base, options);
};

const edit = (r: RecordRow) => {
    inline.value = null;
    editing.value = r.id;
    Object.assign(form, { ...r, name: relativeName(r.name, props.zone.name), comment: r.comment ?? '' });
};

const toggle = (r: RecordRow) =>
    router.put(`${base}/${r.id}`, { ...r, name: relativeName(r.name, props.zone.name), disabled: !r.disabled }, { preserveScroll: true });

const remove = (r: RecordRow) => {
    if (confirm(trans('Delete :type record :name?', { type: r.type, name: r.name }))) {
        router.delete(`${base}/${r.id}`, { preserveScroll: true });
    }
};

const deleteZone = () => {
    if (confirm(trans('Delete zone :name and all its records?', { name: props.zone.name }))) {
        router.delete(`/zones/${props.zone.id}`);
    }
};
</script>

<template>
  <Head :title="zone.name" />
  <AppLayout :title="$t('Zones & Records')">
    <div class="mb-4 flex flex-wrap items-center gap-3">
      <Link href="/zones" class="btn btn-text btn-sm btn-square" :aria-label="$t('Back')"><ArrowLeft class="size-4" :stroke-width="1.5" /></Link>
      <h2 class="font-mono text-lg font-semibold">{{ zone.name }}</h2>
      <span class="badge badge-soft badge-sm" :class="{ 'badge-info': delegated || zone.transfer_enabled }">{{ $t(zoneTypeLabels[displayType(zone)] ?? zone.type) }}</span>
      <span v-if="manual" class="badge badge-soft badge-warning badge-sm">{{ $t('Manual publishing') }}</span>
      <span v-if="zone.view !== 'default'" class="badge badge-soft badge-secondary badge-sm font-mono">{{ $t('view') }} {{ zone.view }}</span>
      <span class="text-base-content/60 font-mono text-sm">serial {{ zone.serial }}</span>
      <div class="ml-auto flex flex-wrap items-center gap-2">
        <div v-if="!delegated" class="join" role="group" :aria-label="$t('Export')">
          <a
            v-for="f in ['bind', 'json', 'yaml']"
            :key="f"
            :href="`/zones/${zone.id}/export?format=${f}`"
            class="btn btn-text btn-sm join-item font-mono"
            :aria-label="$t('Export as :format', { format: f.toUpperCase() })"
          >
            <Download v-if="f === 'bind'" class="size-4" :stroke-width="1.5" /> {{ f.toUpperCase() }}
          </a>
        </div>
        <ImportDialog v-if="!delegated && can.manageZone" :key="zone.serial" :url="`/zones/${zone.id}/import`" :zone-name="zone.name" />
        <button v-if="can.manageZone" class="btn btn-soft btn-error btn-sm" @click="deleteZone">
          <Trash2 class="size-4" :stroke-width="1.5" /> {{ $t('Delete zone') }}
        </button>
      </div>
    </div>

    <div v-if="createdKey" class="alert alert-soft alert-warning mb-4 flex-col items-start gap-2" role="status">
      <p class="text-sm">{{ $t('TSIG key :name created. Copy the secret now: it is shown only once.', { name: createdKey.name }) }}</p>
      <div class="flex w-full items-center gap-2">
        <code class="min-w-0 flex-1 break-all font-mono text-sm">{{ createdKey.algorithm }} · {{ createdKey.secret }}</code>
        <button type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Copy')" @click="copy(createdKey.secret)">
          <Copy class="size-4" :stroke-width="1.5" />
        </button>
        <span v-if="copied" class="text-success text-xs">{{ $t('Copied.') }}</span>
      </div>
    </div>

    <div class="grid gap-4 lg:grid-cols-[1fr_20rem]">
      <div v-if="delegated" class="space-y-4">
        <DestinationsCard :key="zone.serial" :zone-id="zone.id" :type="zone.type" :destinations="zone.forwarders" :can-edit="can.manageZone" />
        <TransferCard
          v-if="slave"
          :key="`xfr-${zone.serial}`"
          :zone-id="zone.id"
          type="slave"
          :transfer-allow="[]"
          :also-notify="[]"
          :tsig-key-id="zone.tsig_key_id"
          :tsig-keys="tsigKeys"
          :can-edit="can.manageZone"
        />
        <p class="text-base-content/60 text-sm">
          <template v-if="slave">
            {{ $t('Each node transfers this zone (AXFR) from the masters; its records are not kept in the Control Plane.') }}
            <span class="font-mono">{{ $t('Serial reported by the nodes') }}: {{ nodeSerial ?? '—' }}</span>
          </template>
          <template v-else>
            {{ zone.type === 'stub' ? $t('Queries for this zone are sent to these authoritative servers (RD=0).') : $t('Queries for this zone are forwarded to these resolvers.') }}
          </template>
        </p>
      </div>

      <div v-else class="space-y-4">
        <form v-if="can.manageRecords" class="card border-base-300 border" @submit.prevent="submit">
          <div class="card-body gap-2">
            <div class="flex flex-wrap items-start gap-2">
              <select ref="typeSelect" v-model="form.type" class="select w-28" :aria-label="$t('Type')">
                <option v-for="t in recordTypes" :key="t" :value="t">{{ t }}</option>
              </select>
              <input v-model="form.name" class="input w-36 font-mono" placeholder="@" :aria-label="$t('Name')" />
              <input
                v-model="form.content"
                class="input min-w-48 flex-1 font-mono"
                :class="{ 'is-invalid': form.content && !contentValid }"
                :placeholder="contentHints[form.type] ?? $t('Content')"
                :aria-label="$t('Content')"
              />
              <input v-if="hasPriority(form.type)" v-model.number="form.priority" type="number" min="0" max="65535" class="input w-24" :placeholder="$t('Priority')" :aria-label="$t('Priority')" />
              <input v-model.number="form.ttl" type="number" min="0" class="input w-24 font-mono" aria-label="TTL" />
              <input v-model="form.comment" class="input min-w-40 flex-1 basis-full sm:basis-auto" maxlength="255" :placeholder="$t('Comment (optional)')" :aria-label="$t('Comment')" />
              <button type="submit" class="btn btn-primary" :disabled="!canSave">
                <component :is="editing ? Save : Plus" class="size-4" :stroke-width="1.5" />
                {{ editing ? $t('Save') : $t('Add') }}
              </button>
              <button v-if="editing" type="button" class="btn btn-text btn-square" :aria-label="$t('Cancel')" @click="reset">
                <X class="size-4" :stroke-width="1.5" />
              </button>
            </div>
            <label v-if="isAddress" class="flex w-fit cursor-pointer items-center gap-2 text-sm">
              <input v-model="form.ptr" type="checkbox" class="checkbox checkbox-sm" />
              {{ $t('Create PTR in the reverse zone') }}
            </label>
            <p v-for="(message, field) in form.errors" :key="field" class="text-error text-xs" role="alert">{{ message }}</p>
            <p v-for="w in warnings" :key="w" class="text-warning text-xs" role="status">{{ w }}</p>
          </div>
        </form>

        <div class="card border-base-300 overflow-hidden border">
          <div class="flex flex-wrap items-center gap-2 p-3">
            <select v-model="typeFilter" class="select select-sm w-40" :aria-label="$t('Filter by type')">
              <option value="">{{ $t('All types') }}</option>
              <option v-for="t in recordTypes" :key="t" :value="t">{{ t }}</option>
            </select>
            <span class="text-base-content/60 text-sm">{{ visible.length }} {{ $t('records') }}</span>
            <span v-if="can.manageRecords" class="text-base-content/50 ml-auto hidden text-xs md:inline">{{ $t('Click content or TTL to edit · Enter saves · Esc cancels') }}</span>
          </div>
          <div class="overflow-x-auto">
            <div class="min-w-[46rem]" role="table" :aria-label="$t('Records')" :aria-rowcount="visible.length">
              <div :class="rowGrid" class="bg-base-200 text-base-content/70 border-base-300 border-y px-3 py-2 text-xs font-medium" role="row">
                <span role="columnheader">{{ $t('Name') }}</span>
                <span role="columnheader">{{ $t('Type') }}</span>
                <span role="columnheader">{{ $t('Content') }}</span>
                <span role="columnheader">TTL</span>
                <span role="columnheader" class="sr-only">{{ $t('Actions') }}</span>
              </div>
              <VirtualList ref="list" :count="visible.length" :virtual="visible.length > 500" :estimate-size="38" :row-key="(i) => visible[i]?.id ?? i" scroll-class="max-h-[70vh]">
                <template #default="{ index }">
                  <div
                    v-if="visible[index]"
                    :class="[rowGrid, visible[index].id === highlight ? 'bg-primary/10 ring-primary/40 ring-1 ring-inset' : '', { 'opacity-50': visible[index].disabled }]"
                    class="border-base-300 border-b px-3 py-1.5 text-sm"
                    role="row"
                  >
                    <span class="truncate pt-1 font-mono" role="cell" :title="visible[index].name">{{ relativeName(visible[index].name, zone.name) }}</span>
                    <span class="flex flex-wrap items-center gap-1 pt-0.5" role="cell">
                      <span class="badge badge-soft badge-primary badge-sm">{{ visible[index].type }}</span>
                      <span v-if="visible[index].ptr" class="badge badge-soft badge-sm" :title="$t('Has a PTR in the reverse zone')">PTR</span>
                      <span v-if="manual && visible[index].pending" class="badge badge-soft badge-warning badge-sm">{{ $t('Pending') }}</span>
                    </span>
                    <span class="min-w-0 font-mono" role="cell">
                      <template v-if="inline?.id === visible[index].id && inline.field === 'content'">
                        <input
                          :id="`inline-${visible[index].id}-content`"
                          v-model="inline.value"
                          class="input input-sm w-full font-mono"
                          :class="{ 'is-invalid': inline.error }"
                          :aria-label="$t('Content')"
                          :aria-invalid="!!inline.error"
                          :disabled="inline.saving"
                          @keydown.enter.prevent="saveInline(visible[index])"
                          @keydown.esc.prevent.stop="inline = null"
                        />
                        <span v-if="inline.error" class="text-error mt-0.5 block font-sans text-xs" role="alert">{{ inline.error }}</span>
                      </template>
                      <button
                        v-else
                        type="button"
                        class="block w-full break-all rounded px-1 py-1 text-left"
                        :class="can.manageRecords ? 'hover:bg-base-200 cursor-text' : 'cursor-default'"
                        :disabled="!can.manageRecords"
                        :aria-label="can.manageRecords ? $t('Edit content of :name', { name: relativeName(visible[index].name, zone.name) }) : undefined"
                        @click="startInline(visible[index], 'content')"
                      >
                        <span v-if="visible[index].priority !== null" class="text-base-content/60 mr-1">{{ visible[index].priority }}</span>{{ visible[index].content }}
                      </button>
                      <span v-if="visible[index].comment" class="text-base-content/60 block px-1 font-sans text-xs" :title="$t('Comment')">{{ visible[index].comment }}</span>
                    </span>
                    <span class="font-mono" role="cell">
                      <template v-if="inline?.id === visible[index].id && inline.field === 'ttl'">
                        <input
                          :id="`inline-${visible[index].id}-ttl`"
                          v-model="inline.value"
                          type="number"
                          min="0"
                          class="input input-sm w-full font-mono"
                          :class="{ 'is-invalid': inline.error }"
                          aria-label="TTL"
                          :aria-invalid="!!inline.error"
                          :disabled="inline.saving"
                          @keydown.enter.prevent="saveInline(visible[index])"
                          @keydown.esc.prevent.stop="inline = null"
                        />
                        <span v-if="inline.error" class="text-error mt-0.5 block font-sans text-xs" role="alert">{{ inline.error }}</span>
                      </template>
                      <button
                        v-else
                        type="button"
                        class="w-full rounded px-1 py-1 text-left"
                        :class="can.manageRecords ? 'hover:bg-base-200 cursor-text' : 'cursor-default'"
                        :disabled="!can.manageRecords"
                        :aria-label="can.manageRecords ? $t('Edit TTL of :name', { name: relativeName(visible[index].name, zone.name) }) : undefined"
                        @click="startInline(visible[index], 'ttl')"
                      >
                        {{ visible[index].ttl }}
                      </button>
                    </span>
                    <span class="flex justify-end" role="cell">
                      <template v-if="can.manageRecords">
                        <button class="btn btn-text btn-xs btn-square" :aria-label="visible[index].disabled ? $t('Enable') : $t('Disable')" @click="toggle(visible[index])">
                          <component :is="visible[index].disabled ? EyeOff : Eye" class="size-4" :stroke-width="1.5" />
                        </button>
                        <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="edit(visible[index])">
                          <Pencil class="size-4" :stroke-width="1.5" />
                        </button>
                        <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" @click="remove(visible[index])">
                          <Trash2 class="size-4" :stroke-width="1.5" />
                        </button>
                      </template>
                    </span>
                  </div>
                </template>
                <template #empty>
                  <p class="text-base-content/60 py-8 text-center text-sm">{{ $t('No records.') }}</p>
                </template>
              </VirtualList>
            </div>
          </div>
        </div>
      </div>

      <aside class="space-y-4">
        <SoaCard v-if="!delegated" :key="zone.serial" :zone-id="zone.id" :soa="zone" :can-edit="can.manageZone" />
        <DistributionCard
          v-if="zone.cluster_ids !== undefined || zone.publish_mode !== undefined"
          :key="`dist-${zone.serial}`"
          :zone-id="zone.id"
          :cluster-ids="zone.cluster_ids ?? []"
          :in-catalog="zone.in_catalog ?? null"
          :publish-mode="delegated ? null : zone.publish_mode ?? null"
          :catalog-eligible="!!zone.transfer_enabled"
          :can-edit="can.manageZone"
        />
        <DnssecCard
          v-if="!delegated"
          :key="`dnssec-${zone.serial}`"
          :zone-id="zone.id"
          :enabled="zone.dnssec_enabled"
          :algorithm="zone.dnssec_algorithm"
          :denial="zone.dnssec_denial"
          :ds="dnssec.ds"
          :keys="dnssec.keys"
          :external="dnssec.external"
          :can-edit="can.manageZone"
        />
        <TransferCard
          v-if="!delegated"
          :key="`xfr-${zone.serial}`"
          :zone-id="zone.id"
          type="native"
          :transfer-allow="zone.transfer_allow"
          :also-notify="zone.also_notify"
          :tsig-key-id="zone.transfer_tsig_key_id"
          :tsig-keys="tsigKeys"
          :can-edit="can.manageZone"
        />
        <DynamicUpdateCard
          v-if="!delegated && updateGrants"
          :key="`ddns-${zone.serial}`"
          :zone-id="zone.id"
          :zone-name="zone.name"
          :grants="updateGrants"
          :enabled="dynamicUpdateEnabled ?? true"
          :tsig-keys="tsigKeys"
          :record-types="recordTypes"
          :can-edit="can.manageZone"
        />
        <RevisionHistory :zone-id="zone.id" :zone-name="zone.name" :serial="zone.serial" :revisions="revisions" :can-restore="can.manageZone" />

      </aside>
    </div>
  </AppLayout>
</template>
