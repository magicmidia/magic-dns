<script setup lang="ts">
import { Head, Link, router, useForm } from '@inertiajs/vue3';
import { ArrowLeft, Eye, EyeOff, History, Pencil, Plus, Save, Trash2, X } from 'lucide-vue-next';
import { computed, ref } from 'vue';
import { trans } from 'laravel-vue-i18n';
import AppLayout from '@/Layouts/AppLayout.vue';
import DestinationsCard from '../Components/DestinationsCard.vue';
import DnssecCard, { type DnssecKeyRow } from '../Components/DnssecCard.vue';
import TransferCard from '../Components/TransferCard.vue';
import SoaCard, { type Soa } from '../Components/SoaCard.vue';
import { isValidContent, relativeName } from '../recordValidation';
import { zoneTypeLabels } from '../zoneTypes';

interface RecordRow {
    id: string;
    name: string;
    type: string;
    content: string;
    ttl: number;
    priority: number | null;
    disabled: boolean;
    comment: string | null;
}

const props = defineProps<{
    zone: {
        id: string;
        name: string;
        type: string;
        serial: number;
        forwarders: string[];
        dnssec_enabled: boolean;
        dnssec_algorithm: number;
        dnssec_denial: string;
        transfer_allow: string[];
        also_notify: string[];
        transfer_tsig_key_id: string | null;
        tsig_key_id: string | null;
    } & Soa;
    dnssec: { ds: string[]; keys: DnssecKeyRow[] };
    tsigKeys: { id: string; name: string }[];
    nodeSerial: number | null;
    records: RecordRow[];
    recordTypes: string[];
    defaultTtl: number;
    revisions: { id: string; serial: number; diff_summary: { added: number; removed: number } | null; created_at: string }[];
    can: { manageRecords: boolean; manageZone: boolean };
}>();

// Forward/stub/slave zones only hold upstream destinations: no records here, no own SOA (docs/09, docs/12 §4).
const delegated = props.zone.type !== 'native';
const slave = props.zone.type === 'slave';
const typeFilter = ref('');
const editing = ref<string | null>(null);
const blank = () => ({ type: 'A', name: '', content: '', ttl: props.defaultTtl, priority: null as number | null, disabled: false, comment: '' });
const form = useForm(blank());

const contentValid = computed(() => isValidContent(form.type, form.content));
const canSave = computed(() => contentValid.value && (form.type !== 'MX' || form.priority !== null) && !form.processing);
const visible = computed(() => props.records.filter((r) => !typeFilter.value || r.type === typeFilter.value));
const base = `/zones/${props.zone.id}/records`;

const reset = () => {
    editing.value = null;
    form.defaults(blank());
    form.reset();
    form.clearErrors();
};

const submit = () => {
    const options = { preserveScroll: true, onSuccess: reset };
    if (editing.value) form.put(`${base}/${editing.value}`, options);
    else form.post(base, options);
};

const edit = (r: RecordRow) => {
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
      <span class="badge badge-soft badge-sm" :class="{ 'badge-info': delegated }">{{ $t(zoneTypeLabels[zone.type] ?? zone.type) }}</span>
      <span class="text-base-content/60 font-mono text-sm">serial {{ zone.serial }}</span>
      <button v-if="can.manageZone" class="btn btn-soft btn-error btn-sm ml-auto" @click="deleteZone">
        <Trash2 class="size-4" :stroke-width="1.5" /> {{ $t('Delete zone') }}
      </button>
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
              <select v-model="form.type" class="select w-28" :aria-label="$t('Type')">
                <option v-for="t in recordTypes" :key="t" :value="t">{{ t }}</option>
              </select>
              <input v-model="form.name" class="input w-36 font-mono" placeholder="@" :aria-label="$t('Name')" />
              <input
                v-model="form.content"
                class="input min-w-48 flex-1 font-mono"
                :class="{ 'is-invalid': form.content && !contentValid }"
                :placeholder="$t('Content')"
                :aria-label="$t('Content')"
              />
              <input v-if="form.type === 'MX'" v-model.number="form.priority" type="number" min="0" max="65535" class="input w-24" :placeholder="$t('Priority')" :aria-label="$t('Priority')" />
              <input v-model.number="form.ttl" type="number" min="0" class="input w-24 font-mono" aria-label="TTL" />
              <button type="submit" class="btn btn-primary" :disabled="!canSave">
                <component :is="editing ? Save : Plus" class="size-4" :stroke-width="1.5" />
                {{ editing ? $t('Save') : $t('Add') }}
              </button>
              <button v-if="editing" type="button" class="btn btn-text btn-square" :aria-label="$t('Cancel')" @click="reset">
                <X class="size-4" :stroke-width="1.5" />
              </button>
            </div>
            <p v-for="(message, field) in form.errors" :key="field" class="text-error text-xs" role="alert">{{ message }}</p>
          </div>
        </form>

        <div class="card border-base-300 overflow-x-auto border">
          <div class="flex items-center gap-2 p-3">
            <select v-model="typeFilter" class="select select-sm w-40" :aria-label="$t('Filter by type')">
              <option value="">{{ $t('All types') }}</option>
              <option v-for="t in recordTypes" :key="t" :value="t">{{ t }}</option>
            </select>
            <span class="text-base-content/60 text-sm">{{ visible.length }} {{ $t('records') }}</span>
          </div>
          <table class="table table-sm">
            <thead>
              <tr>
                <th>{{ $t('Name') }}</th>
                <th>{{ $t('Type') }}</th>
                <th>{{ $t('Content') }}</th>
                <th>TTL</th>
                <th v-if="can.manageRecords" class="w-28" />
              </tr>
            </thead>
            <tbody>
              <tr v-for="r in visible" :key="r.id" :class="{ 'opacity-50': r.disabled }">
                <td class="font-mono">{{ relativeName(r.name, zone.name) }}</td>
                <td><span class="badge badge-soft badge-primary badge-sm">{{ r.type }}</span></td>
                <td class="max-w-md break-all font-mono">
                  <span v-if="r.priority !== null" class="text-base-content/60">{{ r.priority }} </span>{{ r.content }}
                </td>
                <td class="font-mono">{{ r.ttl }}</td>
                <td v-if="can.manageRecords" class="text-right">
                  <button class="btn btn-text btn-xs btn-square" :aria-label="r.disabled ? $t('Enable') : $t('Disable')" @click="toggle(r)">
                    <component :is="r.disabled ? EyeOff : Eye" class="size-4" :stroke-width="1.5" />
                  </button>
                  <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="edit(r)">
                    <Pencil class="size-4" :stroke-width="1.5" />
                  </button>
                  <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" @click="remove(r)">
                    <Trash2 class="size-4" :stroke-width="1.5" />
                  </button>
                </td>
              </tr>
              <tr v-if="!visible.length">
                <td colspan="5" class="text-base-content/60 py-8 text-center">{{ $t('No records.') }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <aside class="space-y-4">
        <SoaCard v-if="!delegated" :key="zone.serial" :zone-id="zone.id" :soa="zone" :can-edit="can.manageZone" />
        <DnssecCard
          v-if="!delegated"
          :key="`dnssec-${zone.serial}`"
          :zone-id="zone.id"
          :enabled="zone.dnssec_enabled"
          :algorithm="zone.dnssec_algorithm"
          :denial="zone.dnssec_denial"
          :ds="dnssec.ds"
          :keys="dnssec.keys"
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
        <div class="card border-base-300 border">
          <div class="card-body gap-2 text-sm">
            <h3 class="flex items-center gap-1 font-medium"><History class="size-4" :stroke-width="1.5" /> {{ $t('Revisions') }}</h3>
            <ul class="space-y-1">
              <li v-for="rev in revisions" :key="rev.id" class="flex justify-between font-mono">
                <span>{{ rev.serial }}</span>
                <span v-if="rev.diff_summary">
                  <span class="text-success">+{{ rev.diff_summary.added }}</span>
                  <span class="text-error ml-1">-{{ rev.diff_summary.removed }}</span>
                </span>
              </li>
            </ul>
          </div>
        </div>
      </aside>
    </div>
  </AppLayout>
</template>
