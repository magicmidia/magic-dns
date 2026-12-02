<script setup lang="ts">
import { Head, Link, router, useForm, usePage } from '@inertiajs/vue3';
import { watchDebounced } from '@vueuse/core';
import { Layers, Lock, Plus, Search } from 'lucide-vue-next';
import { computed, onMounted, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import type { SharedProps } from '@/types';
import ImportDialog from '../Components/ImportDialog.vue';
import TsigKeyPicker from '../Components/TsigKeyPicker.vue';
import { creatableTypes, destinationErrors, destinationsField, displayType, parseDestinations, syncTone, zoneTypeLabels } from '../zoneTypes';

interface ZoneRow {
    id: string;
    name: string;
    type: string;
    view: string;
    serial: number;
    records_count: number;
    dnssec: boolean;
    /** C1: native zone with a non-empty transfer_allow. */
    transfer_enabled?: boolean;
    /** C2/C11: target nodes on the latest serial; lagging = names of the nodes behind. */
    sync?: { synced: number; total: number; lagging?: string[] } | null;
    updated_at?: string | null;
}

const props = defineProps<{
    zones: { data: ZoneRow[]; links: { url: string | null; label: string; active: boolean }[] };
    filters: { search: string; view: string; type?: string; class?: string };
    views: { id: string; name: string }[];
    /** C26 record templates; C14 clusters come from the shared clusterFilter. */
    templates?: { id: string; name: string }[];
    tsigKeys?: { id: string; name: string }[];
    tsigAlgorithms?: string[];
    can: { manage: boolean; manageTsig?: boolean };
}>();

const page = usePage<SharedProps>();
const clusters = computed(() => page.props.clusterFilter?.options ?? []);

const search = ref(props.filters.search);
const viewFilter = ref(props.filters.view);
const typeFilter = ref(props.filters.type ?? '');
const classFilter = ref(props.filters.class ?? '');
const multiView = computed(() => props.views.length > 1);
const hasSync = computed(() => props.zones.data.some((z) => z.sync));
const reload = () =>
    router.get(
        '/zones',
        { search: search.value || undefined, view: viewFilter.value || undefined, type: typeFilter.value || undefined, class: classFilter.value || undefined },
        { preserveState: true, replace: true },
    );
watchDebounced(search, reload, { debounce: 300 });
const setClass = (value: string) => {
    classFilter.value = value;
    reload();
};
// Zone classes (C34): external, internal (non-default view or internal visibility) and reverse (*.arpa).
const classes = [
    { id: '', label: 'All' },
    { id: 'external', label: 'External' },
    { id: 'internal', label: 'Internal' },
    { id: 'reverse', label: 'Reverse' },
];

const syncDot = { ok: 'bg-success', lagging: 'bg-warning', failed: 'bg-error', none: 'bg-base-content/30' };
const changedAt = (iso?: string | null) => (iso ? new Date(iso).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' }) : '—');

const dialog = ref<HTMLDialogElement | null>(null);
// Command Palette "New zone" lands here with ?create=1.
onMounted(() => {
    if (props.can.manage && new URLSearchParams(window.location.search).get('create') === '1') dialog.value?.showModal();
});
const form = useForm({
    name: '',
    type: 'native',
    view: '',
    soa_primary_ns: '',
    soa_admin_email: '',
    destinations: '',
    transfer_allow: '',
    cluster_ids: [] as string[],
    template: '',
    dnssec: false,
    in_catalog: true,
    publish_mode: 'auto',
    tsig_key_id: '',
    tsig_key: null as { name: string; algorithm: string } | null,
});
const authoritative = computed(() => form.type === 'native' || form.type === 'master');
const destinationsKey = computed(() => destinationsField(form.type));
const destinationMessages = computed(() => destinationErrors(form.errors, destinationsKey.value));
const allowMessages = computed(() => destinationErrors(form.errors, 'transfer_allow'));
const create = () =>
    form
        .transform(({ destinations, transfer_allow, template, tsig_key_id, tsig_key, ...data }) => {
            const common = { name: data.name, type: data.type, view: data.view || null, cluster_ids: data.cluster_ids };
            if (data.type === 'native' || data.type === 'master') {
                return {
                    ...common,
                    soa_primary_ns: data.soa_primary_ns,
                    soa_admin_email: data.soa_admin_email,
                    dnssec: data.dnssec,
                    in_catalog: data.in_catalog,
                    publish_mode: data.publish_mode,
                    template: template || null,
                    ...(data.type === 'master' ? { transfer_allow: parseDestinations(transfer_allow) } : {}),
                };
            }
            return {
                ...common,
                [destinationsField(data.type)]: parseDestinations(destinations),
                ...(data.type === 'slave' ? (tsig_key ? { tsig_key } : { tsig_key_id: tsig_key_id || null }) : {}),
            };
        })
        .post('/zones', { onSuccess: () => dialog.value?.close() });
</script>

<template>
  <Head :title="$t('Zones & Records')" />
  <AppLayout :title="$t('Zones & Records')">
    <div class="mb-3 flex flex-wrap items-center gap-2">
      <label class="input flex max-w-sm flex-1 items-center gap-2">
        <Search class="size-4 shrink-0 opacity-60" :stroke-width="1.5" />
        <input v-model="search" type="search" class="grow" :placeholder="$t('Search zones')" :aria-label="$t('Search zones')" />
      </label>
      <select v-model="typeFilter" class="select select-sm w-52" :aria-label="$t('Filter by type')" @change="reload">
        <option value="">{{ $t('All types') }}</option>
        <option v-for="t in creatableTypes" :key="t" :value="t">{{ $t(zoneTypeLabels[t]) }}</option>
      </select>
      <select v-if="multiView" v-model="viewFilter" class="select select-sm w-40" :aria-label="$t('Filter by view')" @change="reload">
        <option value="">{{ $t('All views') }}</option>
        <option v-for="v in views" :key="v.id" :value="v.id">{{ v.name }}</option>
      </select>
      <div class="ml-auto flex flex-wrap gap-2">
        <Link href="/views" class="btn btn-text btn-sm"><Layers class="size-4" :stroke-width="1.5" /> {{ $t('Views') }}</Link>
        <ImportDialog v-if="can.manage" url="/zones/import" :views="views" />
        <button v-if="can.manage" class="btn btn-primary btn-sm" @click="dialog?.showModal()">
          <Plus class="size-4" :stroke-width="1.5" /> {{ $t('New zone') }}
        </button>
      </div>
    </div>

    <div class="mb-3 flex gap-1 overflow-x-auto" role="tablist" :aria-label="$t('Zone class')">
      <button
        v-for="c in classes"
        :key="c.id"
        type="button"
        role="tab"
        class="btn btn-sm shrink-0"
        :class="classFilter === c.id ? 'btn-soft btn-primary' : 'btn-text'"
        :aria-selected="classFilter === c.id"
        @click="setClass(c.id)"
      >
        {{ $t(c.label) }}
      </button>
    </div>

    <div class="card border-base-300 overflow-x-auto border">
      <table class="table">
        <thead>
          <tr>
            <th>{{ $t('Zone') }}</th>
            <th>{{ $t('Type') }}</th>
            <th v-if="multiView">{{ $t('View') }}</th>
            <th>{{ $t('Serial') }}</th>
            <th>{{ $t('Records') }}</th>
            <th v-if="hasSync">{{ $t('Sync') }}</th>
            <th>DNSSEC</th>
            <th>{{ $t('Changed') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="zone in zones.data" :key="zone.id" class="hover">
            <td><Link :href="`/zones/${zone.id}`" class="link link-hover font-mono">{{ zone.name }}</Link></td>
            <td>
              <span class="badge badge-soft badge-sm whitespace-nowrap" :class="{ 'badge-info': displayType(zone) !== 'native' }">
                {{ $t(zoneTypeLabels[displayType(zone)] ?? zone.type) }}
              </span>
            </td>
            <td v-if="multiView" class="font-mono text-sm">{{ zone.view }}</td>
            <td class="font-mono text-sm">{{ zone.serial }}</td>
            <td>{{ zone.records_count }}</td>
            <td v-if="hasSync">
              <span
                v-if="zone.sync"
                class="flex items-center gap-1.5 whitespace-nowrap text-sm"
                :class="{ 'text-warning': syncTone(zone.sync.synced, zone.sync.total) === 'lagging', 'text-error': syncTone(zone.sync.synced, zone.sync.total) === 'failed' }"
                :title="zone.sync.lagging?.length ? `${$t('Behind')}: ${zone.sync.lagging.join(', ')}` : undefined"
              >
                <span class="size-2 rounded-full" :class="syncDot[syncTone(zone.sync.synced, zone.sync.total)]" aria-hidden="true" />
                <span class="font-mono">{{ zone.sync.synced }}/{{ zone.sync.total }}</span> {{ $t('nodes') }}
                <span v-if="zone.sync.lagging?.length" class="sr-only">— {{ $t('Behind') }}: {{ zone.sync.lagging.join(', ') }}</span>
              </span>
              <span v-else class="text-base-content/40">—</span>
            </td>
            <td><Lock class="size-4" :class="zone.dnssec ? 'text-success' : 'opacity-30'" :stroke-width="1.5" :aria-label="zone.dnssec ? $t('Signed') : $t('Unsigned')" /></td>
            <td class="text-base-content/60 whitespace-nowrap text-xs" :title="zone.updated_at ?? undefined">{{ changedAt(zone.updated_at) }}</td>
          </tr>
          <tr v-if="!zones.data.length">
            <td :colspan="6 + (multiView ? 1 : 0) + (hasSync ? 1 : 0)" class="text-base-content/60 py-8 text-center">
              {{ filters.search || filters.type || filters.class ? $t('No zones match these filters.') : $t('No zones yet.') }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-if="zones.links.length > 3" class="mt-3 flex flex-wrap gap-1">
      <Link
        v-for="link in zones.links"
        :key="link.label"
        :href="link.url ?? ''"
        class="btn btn-sm"
        :class="{ 'btn-primary': link.active, 'btn-disabled': !link.url }"
        preserve-state
        v-html="link.label"
      />
    </div>

    <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-lg rounded-[13px] p-0 backdrop:bg-black/40">
      <form class="max-h-[85vh] space-y-3 overflow-y-auto p-5" @submit.prevent="create">
        <h2 class="text-lg font-semibold">{{ $t('New zone') }}</h2>
        <FormField id="zone-name" :label="$t('Zone name')" :error="form.errors.name">
          <input id="zone-name" v-model="form.name" class="input w-full font-mono" placeholder="example.com" required />
        </FormField>
        <FormField id="zone-type" :label="$t('Zone type')" :error="form.errors.type">
          <select id="zone-type" v-model="form.type" class="select w-full">
            <option v-for="t in creatableTypes" :key="t" :value="t">{{ $t(zoneTypeLabels[t]) }}</option>
          </select>
        </FormField>
        <FormField v-if="multiView" id="zone-view" :label="$t('View')" :error="form.errors.view">
          <select id="zone-view" v-model="form.view" class="select w-full">
            <option value="">default</option>
            <option v-for="v in views.filter((v) => v.name !== 'default')" :key="v.id" :value="v.id">{{ v.name }}</option>
          </select>
        </FormField>

        <template v-if="authoritative">
          <FormField id="zone-ns" :label="$t('Primary name server')" :error="form.errors.soa_primary_ns">
            <input id="zone-ns" v-model="form.soa_primary_ns" class="input w-full font-mono" placeholder="ns1.example.com" required />
          </FormField>
          <FormField id="zone-email" :label="$t('Administrator e-mail')" :error="form.errors.soa_admin_email">
            <input id="zone-email" v-model="form.soa_admin_email" type="email" class="input w-full" placeholder="hostmaster@example.com" required />
          </FormField>
          <FormField v-if="form.type === 'master'" id="zone-allow" :label="$t('AXFR allowed from (CIDR, one per line)')">
            <textarea id="zone-allow" v-model="form.transfer_allow" rows="3" class="textarea w-full font-mono text-sm" placeholder="192.0.2.0/24" required />
            <p v-for="m in allowMessages" :key="m" class="text-error mt-1 text-xs" role="alert">{{ m }}</p>
            <p v-if="!allowMessages.length" class="text-base-content/60 mt-1 text-xs">{{ $t('A primary zone with transfer needs at least one authorized CIDR.') }}</p>
          </FormField>
          <FormField v-if="templates?.length" id="zone-template" :label="$t('Record template')" :error="form.errors.template">
            <select id="zone-template" v-model="form.template" class="select w-full">
              <option value="">{{ $t('None') }}</option>
              <option v-for="t in templates" :key="t.id" :value="t.id">{{ t.name }}</option>
            </select>
          </FormField>
          <FormField id="zone-publish" :label="$t('Publishing')" :error="form.errors.publish_mode">
            <select id="zone-publish" v-model="form.publish_mode" class="select w-full">
              <option value="auto">{{ $t('Automatic (every change is published)') }}</option>
              <option value="manual">{{ $t('Manual (changes wait for “Publish”)') }}</option>
            </select>
          </FormField>
          <div class="flex flex-wrap gap-x-5 gap-y-2">
            <label class="flex cursor-pointer items-center gap-2 text-sm"><input v-model="form.dnssec" type="checkbox" class="checkbox checkbox-sm" /> {{ $t('Sign with DNSSEC') }}</label>
            <label v-if="form.type === 'master'" class="flex cursor-pointer items-center gap-2 text-sm">
              <input v-model="form.in_catalog" type="checkbox" class="checkbox checkbox-sm" /> {{ $t('Include in the catalog zone') }}
            </label>
          </div>
        </template>
        <template v-else>
          <FormField id="zone-destinations" :label="destinationsKey === 'masters' ? $t('Masters (one per line)') : $t('Forwarders (one per line)')">
            <textarea
              id="zone-destinations"
              v-model="form.destinations"
              rows="4"
              class="textarea w-full font-mono text-sm"
              :placeholder="destinationsKey === 'masters' ? '192.0.2.53\n[2001:db8::53]:5353\ntls://192.0.2.54@ns1.example.com' : '192.0.2.53\ntls://1.1.1.1@cloudflare-dns.com\nhttps://dns.example/dns-query'"
              required
            />
            <p v-for="message in destinationMessages" :key="message" class="text-error mt-1 text-xs" role="alert">{{ message }}</p>
            <p v-if="form.type === 'slave'" class="text-base-content/60 mt-1 text-xs">{{ $t('Use tls://address@name for zone transfer over TLS (XoT).') }}</p>
          </FormField>
          <TsigKeyPicker
            v-if="form.type === 'slave'"
            v-model:key-id="form.tsig_key_id"
            v-model:new-key="form.tsig_key"
            :keys="tsigKeys ?? []"
            :algorithms="tsigAlgorithms ?? ['hmac-sha256']"
            :can-create="can.manageTsig ?? false"
            :errors="form.errors"
          />
        </template>

        <fieldset v-if="clusters.length" class="space-y-1">
          <legend class="label-text mb-1 text-sm">{{ $t('Clusters') }}</legend>
          <div class="flex flex-wrap gap-x-4 gap-y-1">
            <label v-for="c in clusters" :key="c.id" class="flex cursor-pointer items-center gap-2 text-sm">
              <input v-model="form.cluster_ids" type="checkbox" class="checkbox checkbox-sm" :value="c.id" /> {{ c.name }}
            </label>
          </div>
          <p class="text-base-content/60 text-xs">{{ $t('None selected = served by all clusters.') }}</p>
          <p v-if="form.errors.cluster_ids" class="text-error text-xs" role="alert">{{ form.errors.cluster_ids }}</p>
        </fieldset>

        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Create') }}</button>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
