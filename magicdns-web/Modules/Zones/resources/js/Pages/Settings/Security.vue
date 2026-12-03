<script setup lang="ts">
import { Head, Link, router, useForm, usePage } from '@inertiajs/vue3';
import { useClipboard } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { ArrowDown, ArrowUp, Copy, KeyRound, Pencil, Plus, RotateCw, Trash2, TriangleAlert } from 'lucide-vue-next';
import { ref, watch } from 'vue';
import FormField from '@/Components/FormField.vue';
import NodeScopeSelect from '@/Components/NodeScopeSelect.vue';
import SettingsTabs from '@/Components/SettingsTabs.vue';
import { useAuth } from '@/composables/useAuth';
import { fetchNodeSection, fromLines, nodeSection, toLines, type NodeSection } from '@/composables/nodeConfig';
import AppLayout from '@/Layouts/AppLayout.vue';

interface TsigKeyRow {
    id: string;
    name: string;
    algorithm: string;
    zones: string[];
    grants: string[];
    created_at: string | null;
    rotated_at: string | null;
    rotation_due_at: string | null;
}
interface AclRow {
    id: string;
    name: string;
    cidrs: string[];
    description: string | null;
    /** Node-config settings citing it ("<scope>/<section>"); an ACL in use cannot be deleted. */
    used_by: string[];
}
interface RpzList {
    id: string;
    name: string;
    source: 'url' | 'axfr';
    source_url: string | null;
    axfr_server: string | null;
    axfr_zone: string | null;
    action: string | null;
    enabled: boolean;
    rules_count: number;
    last_fetched_at: string | null;
    last_error: string | null;
}

const props = defineProps<{
    tsigKeys: TsigKeyRow[];
    tsigRotationDays: number;
    acls: AclRow[];
    /** Global `rrl`/`hardening` node-config sections (C6); null = not set globally. */
    nodeSections: { rrl: NodeSection | null; hardening: NodeSection | null };
    rpzLists: RpzList[];
    dynamicUpdate: { enabled: boolean; zones: { id: string; name: string; manual: boolean }[] };
}>();

// ACLs and node-config sections are written with settings.manage; the page itself needs security.manage.
const canConfigure = useAuth().can('settings.manage');
const options = { preserveScroll: true };

// RPZ list order (M-CFG-SEG): the first list that blocks a name wins; moving one publishes a new filter revision.
const canOrderLists = useAuth().can('filtering.manage');
const moveList = (i: number, step: -1 | 1) => {
    const ids = props.rpzLists.map((l) => l.id);
    [ids[i], ids[i + step]] = [ids[i + step], ids[i]];
    router.put('/filtering/blocklists/order', { ids }, options);
};
const day = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString() : '—');
const ageDays = (iso: string | null) => (iso ? Math.floor((Date.now() - new Date(iso).getTime()) / 86_400_000) : null);
const overdue = (iso: string | null) => !!iso && new Date(iso).getTime() < Date.now();
const firstError = (errors: Record<string, string | undefined>, field: string) =>
    errors[field] ?? Object.entries(errors).find(([key]) => key.startsWith(`${field}.`))?.[1];

// TSIG rotation: the new secret comes once in the flash and is never re-displayed.
const rotated = ref<{ name: string; algorithm: string; secret: string; zones?: string[] } | null>(null);
const { copy, copied } = useClipboard();
const rotate = (key: TsigKeyRow) => {
    if (!confirm(trans('Rotate TSIG key :name? Peers using it must receive the new secret.', { name: key.name }))) return;
    router.post(`/security/tsig-keys/${key.id}/rotate`, {}, { ...options, onFlash: (flash) => (rotated.value = (flash.tsigSecret as typeof rotated.value | undefined) ?? null) });
};

// Age after which a key shows as due (and the tsig_rotation_due incident opens).
const rotation = useForm({ days: props.tsigRotationDays });
const saveRotation = () => rotation.put('/settings/tsig-rotation', { ...options, onSuccess: () => rotation.defaults() });

// Named ACLs (existing /acls routes, referenced as acl:<name>).
const aclDialog = ref<HTMLDialogElement | null>(null);
const editingAcl = ref<AclRow | null>(null);
const acl = useForm({ name: '', cidrs: '', description: '' });
const openAcl = (row: AclRow | null) => {
    editingAcl.value = row;
    acl.defaults({ name: row?.name ?? '', cidrs: toLines(row?.cidrs), description: row?.description ?? '' });
    acl.reset();
    acl.clearErrors();
    aclDialog.value?.showModal();
};
const saveAcl = () => {
    const done = { ...options, onSuccess: () => aclDialog.value?.close() };
    acl.transform((d) => ({ ...d, cidrs: fromLines(d.cidrs), description: d.description || null }));
    if (editingAcl.value) acl.put(`/acls/${editingAcl.value.id}`, done);
    else acl.post('/acls', done);
};
const removeAcl = (row: AclRow) => {
    if (confirm(trans('Delete ACL :name?', { name: row.name }))) router.delete(`/acls/${row.id}`, options);
};
const page = usePage();

// RRL and hardening: whole sections (C6) at the chosen scope (global from the props, others fetched).
type RrlConfig = {
    enabled: boolean; responses_per_second: number; errors_per_second: number; window_secs: number; slip: number; v4_prefix: number; v6_prefix: number;
    exempt: string[]; log_only: boolean;
};
type HardeningConfig = { hide_version: boolean; minimal_responses: boolean; refuse_any: boolean; require_tsig_for_transfer: boolean; max_tcp_connections: number };
const rrl = useForm({ scope: 'global', config: nodeSection<RrlConfig>('rrl', props.nodeSections.rrl) });
const exempt = ref(toLines(rrl.config.exempt));
const hardening = useForm({ scope: 'global', config: nodeSection<HardeningConfig>('hardening', props.nodeSections.hardening) });
const scope = ref('global');
const scopeBar = ref<InstanceType<typeof NodeScopeSelect> | null>(null);
const set = ref({ rrl: props.nodeSections.rrl !== null, hardening: props.nodeSections.hardening !== null });
const loadError = ref(false);
const loadSections = async () => {
    loadError.value = false;
    try {
        const [r, h] = await Promise.all([fetchNodeSection('rrl', scope.value), fetchNodeSection('hardening', scope.value)]);
        set.value = { rrl: r !== null, hardening: h !== null };
        rrl.defaults({ scope: scope.value, config: nodeSection<RrlConfig>('rrl', r) });
        rrl.reset();
        rrl.clearErrors();
        hardening.defaults({ scope: scope.value, config: nodeSection<HardeningConfig>('hardening', h) });
        hardening.reset();
        hardening.clearErrors();
        exempt.value = toLines(rrl.config.exempt);
    } catch {
        loadError.value = true;
    }
};
watch(scope, loadSections);
const saved = (section: 'rrl' | 'hardening') => () => {
    set.value[section] = true;
    void scopeBar.value?.refresh();
};
const saveRrl = () =>
    rrl.transform((d) => ({ ...d, config: { ...d.config, exempt: fromLines(exempt.value) } })).put('/settings/node-config/rrl', { ...options, onSuccess: saved('rrl') });
const saveHardening = () => hardening.put('/settings/node-config/hardening', { ...options, onSuccess: saved('hardening') });
const notSet = (section: 'rrl' | 'hardening') =>
    set.value[section]
        ? null
        : scope.value === 'global'
          ? 'Not set globally: nodes use their local file. Saving applies these values to every magic-dnsd node.'
          : 'Not set at this scope: the wider scope (or the local file) applies. Saving overrides it here.';
const err = (form: { errors: object }, field: string) => firstError(form.errors as Record<string, string | undefined>, `config.${field}`);

const rrlNumbers: { key: Exclude<keyof RrlConfig, 'enabled' | 'exempt' | 'log_only'>; label: string }[] = [
    { key: 'responses_per_second', label: 'Responses per second (0 = off)' },
    { key: 'errors_per_second', label: 'Errors per second (0 = off)' },
    { key: 'window_secs', label: 'Window (seconds)' },
    { key: 'slip', label: 'Slip' },
    { key: 'v4_prefix', label: 'IPv4 prefix' },
    { key: 'v6_prefix', label: 'IPv6 prefix' },
];
const hardeningSwitches: { key: Exclude<keyof HardeningConfig, 'max_tcp_connections'>; label: string }[] = [
    { key: 'refuse_any', label: 'Refuse ANY queries' },
    { key: 'hide_version', label: 'Hide version (version.bind)' },
    { key: 'minimal_responses', label: 'Minimal responses' },
    { key: 'require_tsig_for_transfer', label: 'Require TSIG for zone transfers' },
];

const actionLabels: Record<string, string> = { nxdomain: 'NXDOMAIN', nodata: 'NODATA', redirect: 'Redirect', log_only: 'Log only' };

const dynamicEnabled = ref(props.dynamicUpdate.enabled);
const toggleDynamic = () =>
    router.put('/settings/dynamic-update', { enabled: dynamicEnabled.value }, { ...options, onError: () => (dynamicEnabled.value = props.dynamicUpdate.enabled) });
</script>

<template>
  <Head :title="$t('Security')" />
  <AppLayout :title="$t('Settings')">
    <SettingsTabs />

    <div class="grid gap-4 xl:grid-cols-2">
      <!-- TSIG keys -->
      <section class="card border-base-300 border xl:col-span-2" aria-labelledby="sec-tsig">
        <div class="card-body gap-3">
          <div class="flex flex-wrap items-center gap-2">
            <h2 id="sec-tsig" class="card-title text-base">{{ $t('TSIG keys') }}</h2>
            <form class="flex items-center gap-2" @submit.prevent="saveRotation">
              <label for="tsig-rotation-days" class="text-base-content/60 text-xs">{{ $t('Rotation every (days)') }}</label>
              <input id="tsig-rotation-days" v-model.number="rotation.days" type="number" min="1" max="3650" required class="input input-sm w-20 font-mono" />
              <button type="submit" class="btn btn-soft btn-xs" :disabled="rotation.processing || !rotation.isDirty">{{ $t('Save') }}</button>
              <span v-if="rotation.errors.days" class="text-error text-xs" role="alert">{{ rotation.errors.days }}</span>
            </form>
            <Link href="/security/tsig-keys" class="btn btn-text btn-sm ml-auto"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('New TSIG key') }}</Link>
          </div>
          <div class="overflow-x-auto">
            <table class="table table-sm">
              <thead>
                <tr>
                  <th>{{ $t('Name') }}</th>
                  <th>{{ $t('Algorithm') }}</th>
                  <th>{{ $t('Used by') }}</th>
                  <th>{{ $t('Age') }}</th>
                  <th>{{ $t('Rotation due') }}</th>
                  <th><span class="sr-only">{{ $t('Actions') }}</span></th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="key in tsigKeys" :key="key.id">
                  <td class="font-mono"><KeyRound class="text-base-content/50 inline size-4" :stroke-width="1.5" /> {{ key.name }}</td>
                  <td class="font-mono text-xs">{{ key.algorithm }}</td>
                  <td class="max-w-xs text-xs">
                    <p v-if="key.zones.length" class="break-all"><span class="text-base-content/60">{{ $t('Zones') }}:</span> <span class="font-mono">{{ key.zones.join(', ') }}</span></p>
                    <p v-if="key.grants.length" class="break-all"><span class="text-base-content/60">{{ $t('Dynamic update') }}:</span> <span class="font-mono">{{ key.grants.join(', ') }}</span></p>
                    <span v-if="!key.zones.length && !key.grants.length" class="text-base-content/40">—</span>
                  </td>
                  <td class="font-mono text-xs">{{ ageDays(key.rotated_at ?? key.created_at) ?? '—' }} {{ $t('days') }}</td>
                  <td class="text-xs">
                    <span :class="{ 'text-warning flex items-center gap-1': overdue(key.rotation_due_at) }">
                      <TriangleAlert v-if="overdue(key.rotation_due_at)" class="size-4" :stroke-width="1.5" aria-hidden="true" />
                      {{ day(key.rotation_due_at) }}
                      <span v-if="overdue(key.rotation_due_at)" class="sr-only">{{ $t('Overdue') }}</span>
                    </span>
                  </td>
                  <td class="text-right">
                    <button class="btn btn-soft btn-xs" :aria-label="$t('Rotate :name', { name: key.name })" @click="rotate(key)">
                      <RotateCw class="size-3.5" :stroke-width="1.5" /> {{ $t('Rotate') }}
                    </button>
                  </td>
                </tr>
                <tr v-if="!tsigKeys.length">
                  <td colspan="6" class="text-base-content/60 py-6 text-center">{{ $t('No TSIG keys yet.') }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-if="rotated" class="bg-base-200 space-y-2 rounded-lg p-3" role="status">
            <p class="text-sm">{{ $t('Copy the secret now. It is shown only once.') }}</p>
            <p class="font-mono text-xs">{{ rotated.name }} · {{ rotated.algorithm }}</p>
            <div class="flex items-center gap-2">
              <code class="min-w-0 flex-1 break-all font-mono text-sm">{{ rotated.secret }}</code>
              <button type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Copy')" @click="copy(rotated.secret)">
                <Copy class="size-4" :stroke-width="1.5" />
              </button>
              <button type="button" class="btn btn-text btn-sm" @click="rotated = null">{{ $t('Done') }}</button>
            </div>
            <p v-if="rotated.zones?.length" class="text-base-content/70 text-xs">{{ $t('Update the peers of') }} <span class="font-mono">{{ rotated.zones.join(', ') }}</span></p>
            <p v-if="copied" class="text-success text-xs">{{ $t('Copied.') }}</p>
          </div>
        </div>
      </section>

      <!-- Named ACLs -->
      <section class="card border-base-300 border" aria-labelledby="sec-acls">
        <div class="card-body gap-3">
          <div class="flex items-center gap-2">
            <h2 id="sec-acls" class="card-title text-base">{{ $t('Named ACLs') }}</h2>
            <button v-if="canConfigure" class="btn btn-text btn-sm ml-auto" @click="openAcl(null)"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('New ACL') }}</button>
          </div>
          <p class="text-base-content/60 text-xs">{{ $t('Reference an ACL as acl:<name> in any CIDR list of the node configuration.') }}</p>
          <ul class="divide-base-300 divide-y">
            <li v-for="row in acls" :key="row.id" class="flex items-start gap-2 py-2">
              <div class="min-w-0 flex-1">
                <p class="font-mono text-sm font-medium">acl:{{ row.name }}</p>
                <p v-if="row.description" class="text-base-content/70 text-xs">{{ row.description }}</p>
                <p class="text-base-content/60 break-all font-mono text-xs">{{ row.cidrs.join(', ') }}</p>
                <p v-if="row.used_by.length" class="text-base-content/70 break-all text-xs">{{ $t('In use by') }}: <span class="font-mono">{{ row.used_by.join(', ') }}</span></p>
              </div>
              <template v-if="canConfigure">
                <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit :name', { name: row.name })" @click="openAcl(row)"><Pencil class="size-4" :stroke-width="1.5" /></button>
                <button
                  class="btn btn-text btn-xs btn-square text-error"
                  :disabled="row.used_by.length > 0"
                  :title="row.used_by.length ? $t('In use: remove it from the settings above first.') : undefined"
                  :aria-label="$t('Delete :name', { name: row.name })"
                  @click="removeAcl(row)"
                >
                  <Trash2 class="size-4" :stroke-width="1.5" />
                </button>
              </template>
            </li>
            <li v-if="!acls.length" class="text-base-content/60 py-6 text-center text-sm">{{ $t('No named ACLs yet.') }}</li>
          </ul>
          <p v-if="page.props.errors?.acl" class="text-error text-xs" role="alert">{{ page.props.errors.acl }}</p>
        </div>
      </section>

      <!-- Dynamic update -->
      <section class="card border-base-300 border" aria-labelledby="sec-ddns">
        <div class="card-body gap-3">
          <div class="flex items-center gap-2">
            <h2 id="sec-ddns" class="card-title text-base">{{ $t('Dynamic update (RFC 2136)') }}</h2>
            <input v-model="dynamicEnabled" type="checkbox" class="switch switch-primary ml-auto" :aria-label="$t('Accept dynamic updates')" @change="toggleDynamic" />
          </div>
          <label class="flex items-center justify-between gap-2 text-sm">
            {{ $t('Require TSIG') }}
            <input type="checkbox" class="switch switch-primary switch-sm" checked disabled :aria-describedby="'ddns-tsig-hint'" />
          </label>
          <p id="ddns-tsig-hint" class="text-base-content/60 text-xs">{{ $t('Always on: updates must be signed with the TSIG key of a grant; grants are managed on each zone page.') }}</p>
          <p v-if="!dynamicEnabled && dynamicUpdate.zones.length" class="text-warning text-xs" role="status">{{ $t('Off: the grants below are kept but every update is refused.') }}</p>
          <ul class="divide-base-300 divide-y">
            <li v-for="z in dynamicUpdate.zones" :key="z.id" class="flex items-center gap-2 py-1.5 text-sm">
              <Link :href="`/zones/${z.id}`" class="link link-hover font-mono">{{ z.name }}</Link>
              <span v-if="z.manual" class="badge badge-soft badge-sm" :title="$t('Updates wait as drafts until published')">{{ $t('Manual publication') }}</span>
            </li>
            <li v-if="!dynamicUpdate.zones.length" class="text-base-content/60 py-4 text-center text-sm">{{ $t('No zone has update grants.') }}</li>
          </ul>
        </div>
      </section>

      <div class="xl:col-span-2">
        <NodeScopeSelect ref="scopeBar" v-model="scope" :sections="['rrl', 'hardening']" :overridden="set.rrl || set.hardening" @reset="loadSections" />
        <p v-if="loadError" class="text-error -mt-2 mb-2 text-xs" role="alert">{{ $t('Could not load the node configuration of this scope.') }}</p>
      </div>

      <!-- RRL -->
      <form class="card border-base-300 border" aria-labelledby="sec-rrl" @submit.prevent="saveRrl">
        <fieldset class="card-body gap-3" :disabled="!canConfigure">
          <div class="flex items-center gap-2">
            <h2 id="sec-rrl" class="card-title text-base">{{ $t('Response rate limiting (RRL)') }}</h2>
            <input v-model="rrl.config.enabled" type="checkbox" class="switch switch-primary ml-auto" :aria-label="$t('Enable RRL')" />
          </div>
          <span v-if="notSet('rrl')" class="text-base-content/60 text-xs">{{ $t(notSet('rrl') ?? '') }}</span>
          <div class="grid gap-3 sm:grid-cols-3">
            <FormField v-for="f in rrlNumbers" :id="`rrl-${f.key}`" :key="f.key" :label="$t(f.label)" :error="err(rrl, f.key)">
              <input :id="`rrl-${f.key}`" v-model.number="rrl.config[f.key]" type="number" min="0" class="input w-full font-mono" required />
            </FormField>
          </div>
          <FormField id="rrl-exempt" :label="$t('Exempt networks (CIDR or acl:<name>, one per line)')" :error="err(rrl, 'exempt')">
            <textarea id="rrl-exempt" v-model="exempt" rows="3" class="textarea w-full font-mono text-sm" spellcheck="false" />
          </FormField>
          <label class="flex w-fit cursor-pointer items-center gap-2 text-sm">
            <input v-model="rrl.config.log_only" type="checkbox" class="checkbox checkbox-sm" /> {{ $t('Log only (do not drop or truncate)') }}
          </label>
          <div v-if="canConfigure" class="flex justify-end"><button type="submit" class="btn btn-primary btn-sm" :disabled="rrl.processing">{{ $t('Save') }}</button></div>
        </fieldset>
      </form>

      <!-- Hardening -->
      <form class="card border-base-300 border" aria-labelledby="sec-hardening" @submit.prevent="saveHardening">
        <fieldset class="card-body gap-3" :disabled="!canConfigure">
          <h2 id="sec-hardening" class="card-title text-base">{{ $t('Hardening') }}</h2>
          <span v-if="notSet('hardening')" class="text-base-content/60 text-xs">{{ $t(notSet('hardening') ?? '') }}</span>
          <label v-for="s in hardeningSwitches" :key="s.key" class="flex cursor-pointer items-center justify-between gap-2 text-sm">
            {{ $t(s.label) }}
            <input v-model="hardening.config[s.key]" type="checkbox" class="switch switch-primary switch-sm" />
          </label>
          <FormField id="hard-tcp" :label="$t('Maximum TCP connections')" :error="err(hardening, 'max_tcp_connections')">
            <input id="hard-tcp" v-model.number="hardening.config.max_tcp_connections" type="number" min="1" class="input w-full font-mono" required />
          </FormField>
          <div v-if="canConfigure" class="flex justify-end"><button type="submit" class="btn btn-primary btn-sm" :disabled="hardening.processing">{{ $t('Save') }}</button></div>
        </fieldset>
      </form>

      <!-- RPZ lists -->
      <section class="card border-base-300 border xl:col-span-2" aria-labelledby="sec-rpz">
        <div class="card-body gap-3">
          <div class="flex items-center gap-2">
            <h2 id="sec-rpz" class="card-title text-base">{{ $t('RPZ zones') }}</h2>
            <Link href="/filtering/blocklists" class="btn btn-text btn-sm ml-auto">{{ $t('Manage lists') }}</Link>
          </div>
          <div class="overflow-x-auto">
            <table class="table table-sm">
              <thead>
                <tr>
                  <th>{{ $t('Order') }}</th>
                  <th>{{ $t('Name') }}</th>
                  <th>{{ $t('Source') }}</th>
                  <th>{{ $t('Action') }}</th>
                  <th>{{ $t('Rules') }}</th>
                  <th>{{ $t('Last update') }}</th>
                  <th>{{ $t('Status') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(l, i) in rpzLists" :key="l.id" :class="{ 'opacity-60': !l.enabled }">
                  <td class="font-mono text-xs whitespace-nowrap">
                    {{ i + 1 }}
                    <template v-if="canOrderLists">
                      <button type="button" class="btn btn-text btn-square btn-xs" :disabled="i === 0" :aria-label="$t('Move :name up', { name: l.name })" @click="moveList(i, -1)">
                        <ArrowUp class="size-3.5" :stroke-width="1.5" />
                      </button>
                      <button type="button" class="btn btn-text btn-square btn-xs" :disabled="i === rpzLists.length - 1" :aria-label="$t('Move :name down', { name: l.name })" @click="moveList(i, 1)">
                        <ArrowDown class="size-3.5" :stroke-width="1.5" />
                      </button>
                    </template>
                  </td>
                  <td class="font-medium">{{ l.name }}</td>
                  <td class="max-w-xs truncate font-mono text-xs" :title="l.source === 'axfr' ? `${l.axfr_zone} @ ${l.axfr_server}` : (l.source_url ?? '')">
                    <span class="badge badge-soft badge-sm mr-1 font-sans">{{ l.source === 'axfr' ? 'AXFR' : 'URL' }}</span>
                    {{ l.source === 'axfr' ? `${l.axfr_zone} @ ${l.axfr_server}` : l.source_url }}
                  </td>
                  <td class="text-xs">{{ l.action ? (actionLabels[l.action] ? $t(actionLabels[l.action]) : l.action) : $t('Policy default') }}</td>
                  <td class="font-mono text-xs">{{ l.rules_count.toLocaleString() }}</td>
                  <td class="text-xs">{{ l.last_fetched_at ? new Date(l.last_fetched_at).toLocaleString() : '—' }}</td>
                  <td>
                    <span v-if="l.last_error" class="text-error flex items-center gap-1 text-xs" :title="l.last_error"><TriangleAlert class="size-4 shrink-0" :stroke-width="1.5" /> {{ $t('Error') }}</span>
                    <span v-else class="badge badge-soft badge-sm" :class="{ 'badge-success': l.enabled }">{{ l.enabled ? $t('Enabled') : $t('Disabled') }}</span>
                  </td>
                </tr>
                <tr v-if="!rpzLists.length">
                  <td colspan="7" class="text-base-content/60 py-6 text-center">{{ $t('No blocklists yet. Add one from the catalog.') }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>

    <dialog ref="aclDialog" class="bg-base-100 text-base-content m-auto w-full max-w-md rounded-[13px] p-0 backdrop:bg-black/40">
      <form class="space-y-3 p-5" @submit.prevent="saveAcl">
        <h2 class="text-lg font-semibold">{{ editingAcl ? $t('Edit ACL') : $t('New ACL') }}</h2>
        <FormField id="acl-name" :label="$t('Name')" :error="acl.errors.name">
          <input id="acl-name" v-model="acl.name" class="input w-full font-mono" :disabled="!!editingAcl" required maxlength="80" />
        </FormField>
        <FormField id="acl-cidrs" :label="$t('Networks (CIDR, one per line)')" :error="firstError(acl.errors, 'cidrs')">
          <textarea id="acl-cidrs" v-model="acl.cidrs" rows="5" class="textarea w-full font-mono text-sm" spellcheck="false" required />
        </FormField>
        <FormField id="acl-desc" :label="$t('Description')" :error="acl.errors.description">
          <input id="acl-desc" v-model="acl.description" class="input w-full" maxlength="255" />
        </FormField>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="aclDialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="acl.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
