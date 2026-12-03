<script setup lang="ts">
import { Head, Link, router, useForm } from '@inertiajs/vue3';
import { Save, Send } from 'lucide-vue-next';
import { ref, watch } from 'vue';
import FormField from '@/Components/FormField.vue';
import NodeScopeSelect from '@/Components/NodeScopeSelect.vue';
import SettingsTabs from '@/Components/SettingsTabs.vue';
import { fetchNodeSection, fromLines, nodeSection, toLines } from '@/composables/nodeConfig';
import AppLayout from '@/Layouts/AppLayout.vue';
import { destinationErrors } from '../../zoneTypes';

const props = defineProps<{
    settings: { catalog_enabled: boolean; catalog_zone_name: string; default_allow: string[]; default_tsig_key_id: string | null };
    tsigKeys: { id: string; name: string }[];
    /** Global node-config sections (C6); null = not set globally. */
    nodeSections: { transfer: Record<string, unknown> | null; hardening: Record<string, unknown> | null };
    catalog: { zone_id: string | null; serial: number | null; members: string[] };
    /** C8: addresses allowed to transfer the RPZ zone from the magic-dnsd nodes ([] = RPZ export off). */
    rpzConsumers: string[];
}>();

const options = { preserveScroll: true };

// ---- Transfer defaults + catalog zone (one settings record) ----
const form = useForm({
    ...props.settings,
    default_tsig_key_id: props.settings.default_tsig_key_id ?? '',
    default_allow: toLines(props.settings.default_allow),
});
const save = () =>
    form
        .transform((d) => ({ ...d, default_tsig_key_id: d.default_tsig_key_id || null, default_allow: fromLines(d.default_allow) }))
        .put('/settings/transfers', options);
const publishCatalog = () => router.post('/settings/transfers/catalog/publish', {}, options);

// ---- Node side (`transfer` and `hardening` sections at the chosen scope, sent whole) ----
// The global `transfer.also_notify` is the one default also-notify: every zone and the catalog zone (Onda 12).
const scope = ref('global');
const scopeBar = ref<InstanceType<typeof NodeScopeSelect> | null>(null);
const set = ref({ transfer: props.nodeSections.transfer !== null, hardening: props.nodeSections.hardening !== null });
const transfer = useForm({ scope: 'global', config: nodeSection('transfer', props.nodeSections.transfer) });
const hardening = useForm({ scope: 'global', config: nodeSection('hardening', props.nodeSections.hardening) });
const alsoNotify = ref(toLines(transfer.config.also_notify));
const loadError = ref(false);
const loadNodes = async () => {
    loadError.value = false;
    try {
        const [t, h] = await Promise.all([fetchNodeSection('transfer', scope.value), fetchNodeSection('hardening', scope.value)]);
        set.value = { transfer: t !== null, hardening: h !== null };
        transfer.defaults({ scope: scope.value, config: nodeSection('transfer', t) });
        transfer.reset();
        transfer.clearErrors();
        hardening.defaults({ scope: scope.value, config: nodeSection('hardening', h) });
        hardening.reset();
        hardening.clearErrors();
        alsoNotify.value = toLines(transfer.config.also_notify);
    } catch {
        loadError.value = true;
    }
};
watch(scope, loadNodes);
const savingNodes = ref(false);
const saveNodes = () => {
    savingNodes.value = true;
    transfer.config.also_notify = fromLines(alsoNotify.value);
    const done = (section: 'transfer' | 'hardening') => () => {
        set.value[section] = true;
        void scopeBar.value?.refresh();
    };
    const putHardening = () =>
        hardening.isDirty
            ? hardening.put('/settings/node-config/hardening', { ...options, onSuccess: done('hardening'), onFinish: () => (savingNodes.value = false) })
            : (savingNodes.value = false);
    if (transfer.isDirty) transfer.put('/settings/node-config/transfer', { ...options, onSuccess: () => (done('transfer')(), putHardening()), onError: () => (savingNodes.value = false) });
    else putHardening();
};
const alsoNotifyErrors = () => Object.entries(transfer.errors as Record<string, string>).filter(([k]) => k.startsWith('config.also_notify')).map(([, m]) => m);
const nodeError = (f: typeof transfer | typeof hardening, field: string) => (f.errors as Record<string, string | undefined>)[`config.${field}`];
</script>

<template>
  <Head :title="$t('Transfers')" />
  <AppLayout :title="$t('Settings')">
    <SettingsTabs />

    <div class="grid gap-4 xl:grid-cols-2">
      <form class="card border-base-300 border" aria-labelledby="xfr-title" @submit.prevent="save">
        <div class="card-body gap-3">
          <div>
            <h2 id="xfr-title" class="font-semibold">{{ $t('Zone defaults') }}</h2>
            <p class="text-base-content/60 text-sm">{{ $t('Applied to new primary zones with transfer.') }}</p>
          </div>
          <FormField id="xfr-tsig" :label="$t('Default TSIG key')" :error="form.errors.default_tsig_key_id">
            <select id="xfr-tsig" v-model="form.default_tsig_key_id" class="select w-full">
              <option value="">{{ $t('None') }}</option>
              <option v-for="k in tsigKeys" :key="k.id" :value="k.id">{{ k.name }}</option>
            </select>
          </FormField>
          <FormField id="xfr-allow" :label="$t('allow-transfer (CIDR, one per line)')">
            <textarea id="xfr-allow" v-model="form.default_allow" rows="3" class="textarea w-full font-mono text-sm" placeholder="192.0.2.0/24" spellcheck="false" />
            <p v-for="m in destinationErrors(form.errors, 'default_allow')" :key="m" class="text-error mt-1 text-xs" role="alert">{{ m }}</p>
          </FormField>
          <div class="flex justify-end">
            <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing || !form.isDirty"><Save class="size-4" :stroke-width="1.5" /> {{ $t('Save') }}</button>
          </div>
        </div>
      </form>

      <form class="card border-base-300 border" aria-labelledby="node-xfr-title" @submit.prevent="saveNodes">
        <div class="card-body gap-3">
          <div>
            <h2 id="node-xfr-title" class="font-semibold">{{ $t('Transfers on the nodes') }}</h2>
            <p class="text-base-content/60 text-sm">{{ $t('Node configuration of the magic-dnsd nodes at the chosen scope.') }}</p>
          </div>
          <NodeScopeSelect ref="scopeBar" v-model="scope" :sections="['transfer', 'hardening']" :overridden="set.transfer || set.hardening" @reset="loadNodes" />
          <p v-if="loadError" class="text-error text-xs" role="alert">{{ $t('Could not load the node configuration of this scope.') }}</p>
          <p v-else-if="!set.transfer" class="text-base-content/60 text-xs">
            {{ scope === 'global' ? $t('Not set globally: nodes use their local file. Saving applies these values to every magic-dnsd node.') : $t('Not set at this scope: the wider scope (or the local file) applies. Saving overrides it here.') }}
          </p>
          <FormField id="nx-mode" :label="$t('Mode')" :error="nodeError(transfer, 'ixfr')">
            <select id="nx-mode" v-model="transfer.config.ixfr" class="select w-full">
              <option :value="true">{{ $t('IXFR when possible, AXFR otherwise') }}</option>
              <option :value="false">{{ $t('AXFR only') }}</option>
            </select>
          </FormField>
          <div class="grid gap-3 sm:grid-cols-3">
            <FormField id="nx-conc" :label="$t('Concurrent transfers')" :error="nodeError(transfer, 'max_concurrent')">
              <input id="nx-conc" v-model.number="transfer.config.max_concurrent" type="number" min="1" max="1000" class="input w-full font-mono" required />
            </FormField>
            <FormField id="nx-timeout" :label="$t('Timeout (s)')" :error="nodeError(transfer, 'timeout_secs')">
              <input id="nx-timeout" v-model.number="transfer.config.timeout_secs" type="number" min="1" max="3600" class="input w-full font-mono" required />
            </FormField>
            <FormField id="nx-soa" :label="$t('SOA check every (s)')" :error="nodeError(transfer, 'soa_check_secs')">
              <input id="nx-soa" v-model.number="transfer.config.soa_check_secs" type="number" min="1" max="86400" class="input w-full font-mono" required />
            </FormField>
          </div>
          <label class="flex cursor-pointer items-center gap-3 text-sm">
            <input v-model="hardening.config.require_tsig_for_transfer" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Require TSIG on transfers') }}
          </label>
          <label class="flex cursor-pointer items-center gap-3 text-sm">
            <input v-model="transfer.config.weekly_full_axfr" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Full AXFR once a week') }}
          </label>
          <label class="flex cursor-pointer items-center gap-3 text-sm">
            <input v-model="transfer.config.notify" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Automatic NOTIFY after each zone change') }}
          </label>
          <FormField id="nx-notify" :label="$t('Default also-notify (every zone and the catalog zone; IP[:port], one per line)')">
            <textarea id="nx-notify" v-model="alsoNotify" rows="3" class="textarea w-full font-mono text-sm" placeholder="192.0.2.53" spellcheck="false" :disabled="!transfer.config.notify" />
            <p v-for="m in alsoNotifyErrors()" :key="m" class="text-error mt-1 text-xs" role="alert">{{ m }}</p>
          </FormField>
          <p v-if="nodeError(hardening, 'require_tsig_for_transfer')" class="text-error text-xs" role="alert">{{ nodeError(hardening, 'require_tsig_for_transfer') }}</p>
          <div class="flex justify-end">
            <button type="submit" class="btn btn-primary btn-sm" :disabled="savingNodes"><Save class="size-4" :stroke-width="1.5" /> {{ $t('Save') }}</button>
          </div>
        </div>
      </form>

      <form class="card border-base-300 border" aria-labelledby="catalog-title" @submit.prevent="save">
        <div class="card-body gap-3">
          <div class="flex flex-wrap items-start gap-2">
            <div class="flex-1">
              <h2 id="catalog-title" class="font-semibold">{{ $t('Catalog zone') }}</h2>
              <p class="text-base-content/60 text-sm">{{ $t('RFC 9432, version 2: secondaries learn the member zones from it.') }}</p>
            </div>
            <button type="button" class="btn btn-soft btn-sm" :disabled="!settings.catalog_enabled" @click="publishCatalog"><Send class="size-4" :stroke-width="1.5" /> {{ $t('Publish now') }}</button>
          </div>
          <label class="flex cursor-pointer items-center gap-3 text-sm">
            <input v-model="form.catalog_enabled" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Publish a catalog zone') }}
          </label>
          <FormField id="cat-name" :label="$t('Catalog zone name')" :error="form.errors.catalog_zone_name">
            <input id="cat-name" v-model="form.catalog_zone_name" class="input w-full font-mono" maxlength="253" placeholder="catalog.invalid." required />
          </FormField>
          <p class="text-base-content/60 text-sm">
            {{ $t('Serial') }} <span class="font-mono">{{ catalog.serial ?? '—' }}</span> · {{ $t(':count member zones', { count: String(catalog.members.length) }) }}
            <Link v-if="catalog.zone_id" :href="`/zones/${catalog.zone_id}`" class="link link-hover ml-1">{{ $t('Open zone') }}</Link>
          </p>
          <ul v-if="catalog.members.length" class="bg-base-200 max-h-48 overflow-y-auto rounded-lg p-2 font-mono text-xs">
            <li v-for="m in catalog.members" :key="m">{{ m }}</li>
          </ul>
          <p v-else class="text-base-content/60 text-sm">{{ $t('No zones in the catalog. Primary zones with transfer join it when "include in the catalog zone" is on.') }}</p>
          <div class="flex justify-end">
            <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing || !form.isDirty"><Save class="size-4" :stroke-width="1.5" /> {{ $t('Save') }}</button>
          </div>
        </div>
      </form>

      <section class="card border-base-300 border" aria-labelledby="rpz-title">
        <div class="card-body gap-3">
          <div>
            <h2 id="rpz-title" class="font-semibold">{{ $t('Internal DNS sync') }}</h2>
            <p class="text-base-content/60 text-sm">{{ $t('Filtering servers that load the blocklists as an RPZ zone from the magic-dnsd nodes (AXFR + NOTIFY).') }}</p>
          </div>
          <ul v-if="rpzConsumers.length" class="divide-base-300 divide-y">
            <li v-for="ip in rpzConsumers" :key="ip" class="flex items-center gap-2 py-1.5 font-mono text-sm">
              <span class="bg-success size-2 rounded-full" aria-hidden="true" /> {{ ip }}
            </li>
          </ul>
          <p v-else class="text-base-content/60 text-sm">{{ $t('No external filtering server takes the RPZ zone: the export is off.') }}</p>
          <Link href="/drivers" class="link link-hover text-sm">{{ $t('Manage servers') }}</Link>
        </div>
      </section>
    </div>
  </AppLayout>
</template>
