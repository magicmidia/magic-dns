<script setup lang="ts">
import { Head, Link, router, useForm } from '@inertiajs/vue3';
import { watchDebounced } from '@vueuse/core';
import { Layers, Lock, Plus, Search, ShieldAlert } from 'lucide-vue-next';
import { computed, onMounted, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import ImportDialog from '../Components/ImportDialog.vue';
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
    transfer_enabled: boolean;
    /** C2/C11: target nodes on the latest serial; lagging = names of the nodes behind (total 0 = no reports). */
    sync: { synced: number; total: number; lagging: string[] };
    updated_at: string | null;
    /** docs/16 C34 */
    zone_class: 'external' | 'internal' | 'reverse';
    publish_mode: 'auto' | 'manual';
    critical: boolean;
}

const props = defineProps<{
    zones: { data: ZoneRow[]; links: { url: string | null; label: string; active: boolean }[] };
    /** `type` = comma list of native|master|slave|forward|stub (C1). */
    filters: { search: string; view: string; type: string; class: string };
    /** C34 tabs: visible zones per class. */
    classCounts: { external: number; internal: number; reverse: number };
    tsigKeys: { id: string; name: string; algorithm: string }[];
    /** C26 record templates and the C34/C35 defaults of the create form. */
    templates: { id: string; name: string; description: string | null }[];
    zoneDefaults: { two_step_publish: boolean; sign_new_zones: boolean };
    views: { id: string; name: string }[];
    /** C2: clusters a zone may be restricted to ([] = all). */
    clusters: { id: string; name: string }[];
    can: { manage: boolean };
}>();

const search = ref(props.filters.search);
const viewFilter = ref(props.filters.view);
const typeFilter = ref(props.filters.type);
const classFilter = ref(props.filters.class);
const classTabs = computed(() => [
    { key: '', label: 'All', count: props.classCounts.external + props.classCounts.internal + props.classCounts.reverse },
    { key: 'external', label: 'External', count: props.classCounts.external },
    { key: 'internal', label: 'Internal', count: props.classCounts.internal },
    { key: 'reverse', label: 'Reverse', count: props.classCounts.reverse },
]);
const multiView = computed(() => props.views.length > 1);
const hasSync = computed(() => props.zones.data.some((z) => z.sync.total > 0));
const reload = () =>
    router.get(
        '/zones',
        { search: search.value || undefined, view: viewFilter.value || undefined, type: typeFilter.value || undefined, class: classFilter.value || undefined },
        { preserveState: true, replace: true },
    );
watchDebounced(search, reload, { debounce: 300 });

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
    dnssec: false,
    in_catalog: true,
    template: '',
    publish_mode: props.zoneDefaults.two_step_publish ? 'manual' : 'auto',
    critical: false,
    visibility: 'external',
    // D10: '' none, a key ID, or 'new' (created with the zone; its secret is shown once on the zone page).
    tsig_key: '',
    new_tsig_name: '',
    new_tsig_algorithm: 'hmac-sha256',
});
form.dnssec = props.zoneDefaults.sign_new_zones;
const errorOf = (key: string) => (form.errors as Record<string, string | undefined>)[key];
const authoritative = computed(() => form.type === 'native' || form.type === 'master');
const destinationsKey = computed(() => destinationsField(form.type));
const destinationMessages = computed(() => destinationErrors(form.errors, destinationsKey.value));
const allowMessages = computed(() => destinationErrors(form.errors, 'transfer_allow'));
const create = () =>
    form
        .transform(({ destinations, transfer_allow, tsig_key, new_tsig_name, new_tsig_algorithm, ...data }) => {
            const common = { name: data.name, type: data.type, view: data.view || null, cluster_ids: data.cluster_ids, visibility: data.visibility };
            if (data.type === 'native' || data.type === 'master') {
                return {
                    ...common,
                    soa_primary_ns: data.soa_primary_ns.trim() || null,
                    soa_admin_email: data.soa_admin_email.trim() || null,
                    dnssec: data.dnssec,
                    template: data.template || null,
                    publish_mode: data.publish_mode,
                    critical: data.critical,
                    ...(data.type === 'master' ? { transfer_allow: parseDestinations(transfer_allow), in_catalog: data.in_catalog } : {}),
                };
            }
            return {
                ...common,
                [destinationsField(data.type)]: parseDestinations(destinations),
                ...(data.type === 'slave' && tsig_key
                    ? tsig_key === 'new'
                        ? { tsig_key: { name: new_tsig_name.trim(), algorithm: new_tsig_algorithm } }
                        : { tsig_key }
                    : {}),
            };
        })
        .post('/zones', { onSuccess: () => dialog.value?.close() });
</script>

<template>
  <Head :title="$t('Zones & Records')" />
  <AppLayout :title="$t('Zones & Records')">
    <nav class="tabs tabs-bordered mb-3 overflow-x-auto whitespace-nowrap" role="tablist" :aria-label="$t('Zone class')">
      <button
        v-for="t in classTabs"
        :key="t.key"
        type="button"
        role="tab"
        class="tab shrink-0 gap-1.5"
        :class="{ 'tab-active border-primary': classFilter === t.key }"
        :aria-selected="classFilter === t.key"
        @click="classFilter = t.key; reload()"
      >
        {{ $t(t.label) }} <span class="badge badge-soft badge-xs font-mono">{{ t.count }}</span>
      </button>
    </nav>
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
        <ImportDialog v-if="can.manage" url="/zones/import" :views="views" :tsig-keys="tsigKeys" />
        <button v-if="can.manage" class="btn btn-primary btn-sm" @click="dialog?.showModal()">
          <Plus class="size-4" :stroke-width="1.5" /> {{ $t('New zone') }}
        </button>
      </div>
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
            <td>
              <span class="flex items-center gap-1.5">
                <Link :href="`/zones/${zone.id}`" class="link link-hover font-mono">{{ zone.name }}</Link>
                <ShieldAlert v-if="zone.critical" class="text-warning size-3.5 shrink-0" :stroke-width="1.5" :aria-label="$t('Critical')" />
                <span v-if="zone.publish_mode === 'manual'" class="badge badge-soft badge-xs" :title="$t('Two-step publication')">{{ $t('manual') }}</span>
              </span>
            </td>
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
                v-if="zone.sync.total"
                class="flex items-center gap-1.5 whitespace-nowrap text-sm"
                :class="{ 'text-warning': syncTone(zone.sync.synced, zone.sync.total) === 'lagging', 'text-error': syncTone(zone.sync.synced, zone.sync.total) === 'failed' }"
                :title="zone.sync.lagging.length ? `${$t('Behind')}: ${zone.sync.lagging.join(', ')}` : undefined"
              >
                <span class="size-2 rounded-full" :class="syncDot[syncTone(zone.sync.synced, zone.sync.total)]" aria-hidden="true" />
                <span class="font-mono">{{ zone.sync.synced }}/{{ zone.sync.total }}</span> {{ $t('nodes') }}
                <span v-if="zone.sync.lagging.length" class="sr-only">— {{ $t('Behind') }}: {{ zone.sync.lagging.join(', ') }}</span>
              </span>
              <span v-else class="text-base-content/40">—</span>
            </td>
            <td><Lock class="size-4" :class="zone.dnssec ? 'text-success' : 'opacity-30'" :stroke-width="1.5" :aria-label="zone.dnssec ? $t('Signed') : $t('Unsigned')" /></td>
            <td class="text-base-content/60 whitespace-nowrap text-xs" :title="zone.updated_at ?? undefined">{{ changedAt(zone.updated_at) }}</td>
          </tr>
          <tr v-if="!zones.data.length">
            <td :colspan="6 + (multiView ? 1 : 0) + (hasSync ? 1 : 0)" class="text-base-content/60 py-8 text-center">
              {{ filters.search || filters.type || filters.view || filters.class ? $t('No zones match these filters.') : $t('No zones yet.') }}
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
            <input id="zone-ns" v-model="form.soa_primary_ns" class="input w-full font-mono" :placeholder="$t('Empty = default name server')" />
          </FormField>
          <FormField id="zone-email" :label="$t('Administrator e-mail')" :error="form.errors.soa_admin_email">
            <input id="zone-email" v-model="form.soa_admin_email" type="email" class="input w-full" :placeholder="$t('Empty = default contact')" />
          </FormField>
          <FormField v-if="form.type === 'master'" id="zone-allow" :label="$t('AXFR allowed from (CIDR, one per line)')">
            <textarea id="zone-allow" v-model="form.transfer_allow" rows="3" class="textarea w-full font-mono text-sm" placeholder="192.0.2.0/24" required />
            <p v-for="m in allowMessages" :key="m" class="text-error mt-1 text-xs" role="alert">{{ m }}</p>
            <p v-if="!allowMessages.length" class="text-base-content/60 mt-1 text-xs">{{ $t('A primary zone with transfer needs at least one authorized CIDR.') }}</p>
          </FormField>
          <FormField v-if="templates.length" id="zone-template" :label="$t('Record template')" :error="form.errors.template">
            <select id="zone-template" v-model="form.template" class="select w-full">
              <option value="">{{ $t('None') }}</option>
              <option v-for="t in templates" :key="t.id" :value="t.id" :title="t.description ?? undefined">{{ t.name }}</option>
            </select>
          </FormField>
          <FormField id="zone-publish" :label="$t('Publication')" :error="form.errors.publish_mode">
            <select id="zone-publish" v-model="form.publish_mode" class="select w-full">
              <option value="auto">{{ $t('Immediate') }}</option>
              <option value="manual">{{ $t('Two steps (draft, then publish)') }}</option>
            </select>
          </FormField>
          <div class="flex flex-wrap gap-x-5 gap-y-2">
            <label class="flex cursor-pointer items-center gap-2 text-sm"><input v-model="form.dnssec" type="checkbox" class="checkbox checkbox-sm" /> {{ $t('Sign with DNSSEC') }}</label>
            <label class="flex cursor-pointer items-center gap-2 text-sm"><input v-model="form.critical" type="checkbox" class="checkbox checkbox-sm" /> {{ $t('Critical zone (a second user approves changes)') }}</label>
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
          <template v-if="form.type === 'slave'">
            <FormField id="zone-tsig" :label="$t('TSIG key towards the masters')" :error="errorOf('tsig_key')">
              <select id="zone-tsig" v-model="form.tsig_key" class="select w-full">
                <option value="">{{ $t('None') }}</option>
                <option v-for="k in tsigKeys" :key="k.id" :value="k.id">{{ k.name }} ({{ k.algorithm }})</option>
                <option value="new">{{ $t('Create a new key…') }}</option>
              </select>
            </FormField>
            <div v-if="form.tsig_key === 'new'" class="grid grid-cols-[1fr_10rem] gap-3">
              <FormField id="zone-tsig-name" :label="$t('Key name')" :error="errorOf('tsig_key.name')">
                <input id="zone-tsig-name" v-model="form.new_tsig_name" class="input w-full font-mono" maxlength="253" placeholder="xfr-example" required />
              </FormField>
              <FormField id="zone-tsig-alg" :label="$t('Algorithm')" :error="errorOf('tsig_key.algorithm')">
                <select id="zone-tsig-alg" v-model="form.new_tsig_algorithm" class="select w-full font-mono">
                  <option value="hmac-sha256">hmac-sha256</option>
                  <option value="hmac-sha512">hmac-sha512</option>
                </select>
              </FormField>
              <p class="text-base-content/60 col-span-2 text-xs">{{ $t('The secret is generated and shown once on the zone page.') }}</p>
            </div>
          </template>
        </template>

        <FormField id="zone-visibility" :label="$t('Visibility')" :error="form.errors.visibility">
          <select id="zone-visibility" v-model="form.visibility" class="select w-full">
            <option value="external">{{ $t('External') }}</option>
            <option value="internal">{{ $t('Internal') }}</option>
          </select>
        </FormField>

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
