<script setup lang="ts">
import { Head, Link, router, useForm } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { Pencil, Plus, RefreshCw, Save, Trash2, TriangleAlert } from 'lucide-vue-next';
import { ref, watch } from 'vue';
import FormField from '@/Components/FormField.vue';
import NodeScopeSelect from '@/Components/NodeScopeSelect.vue';
import SettingsTabs from '@/Components/SettingsTabs.vue';
import { fetchNodeSection, fromLines, nodeSection, toLines } from '@/composables/nodeConfig';
import AppLayout from '@/Layouts/AppLayout.vue';

interface ActiveKey {
    id: string;
    zone_id: string;
    zone: string;
    role: 'ksk' | 'zsk';
    algorithm: number;
    key_tag: number;
    state: 'published' | 'active' | 'ds_only' | 'retired';
    storage: string;
    label: string | null;
    age_days: number;
    next_rotation_at: string | null;
}

interface EppRegistry {
    id: string;
    name: string;
    host: string;
    port: number;
    username: string;
    suffixes: string[];
    last_used_at: string | null;
    last_error: string | null;
}

const props = defineProps<{
    settings: {
        algorithm: number;
        key_model: string;
        denial: string;
        nsec3_iterations: number;
        ds_digest: number;
        signature_validity_days: number;
        resign_before_days: number;
        dnskey_ttl: number;
        zsk_rotation_days: number;
        ksk_rotation_days: number;
        zsk_method: string;
        ksk_method: string;
        auto_rotate: boolean;
        publish_cds: boolean;
        wait_for_ds: boolean;
        sign_new_zones: boolean;
        key_storage: string;
    };
    algorithms: number[];
    keys: ActiveKey[];
    storages: string[];
    /** Global node-config: `recursion` section (null = not set globally) and logging's log_dnssec_failures. */
    resolverValidation: { recursion: Record<string, unknown> | null; log_dnssec_failures: boolean | null };
    eppRegistries: EppRegistry[];
}>();

const options = { preserveScroll: true };
const algorithmNames: Record<number, string> = { 8: 'RSASHA256', 13: 'ECDSAP256SHA256', 14: 'ECDSAP384SHA384', 15: 'ED25519' };
const keyModels = [
    { value: 'ksk_zsk', label: 'KSK + ZSK' },
    { value: 'csk', label: 'CSK (single key)' },
];
const denials = [
    { value: 'nsec', label: 'NSEC' },
    { value: 'nsec3', label: 'NSEC3' },
    { value: 'nsec3_optout', label: 'NSEC3 opt-out' },
];
const storageLabels: Record<string, { label: string; hint: string }> = {
    database: { label: 'Encrypted file (database)', hint: 'Keys are generated and kept encrypted by MagicDNS.' },
    pkcs11: { label: 'HSM (PKCS#11)', hint: 'The KSK stays in the HSM; module, token and PIN are set on the gateway (MAGICDNS_GATEWAY_PKCS11_*).' },
    offline: { label: 'Offline KSK', hint: 'The KSK never reaches MagicDNS; import the DNSKEY RRSIG signed offline.' },
};
const date = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString() : '—');

// ---- Default policy and rotation ----
const form = useForm({ ...props.settings });
const save = () => form.put('/settings/dnssec', options);

// ---- Active keys: "rotate now" ----
const rotating = ref<string | null>(null);
const rotateError = ref<Record<string, string>>({});
const rotate = (key: ActiveKey) => {
    if (!confirm(trans('Start a :role rollover on :zone now?', { role: key.role.toUpperCase(), zone: key.zone }))) return;
    rotating.value = key.id;
    rotateError.value = {};
    router.post(`/zones/${key.zone_id}/dnssec/rotate`, { role: key.role }, {
        ...options,
        onError: (errors) => (rotateError.value = { [key.id]: errors.role ?? Object.values(errors)[0] ?? trans('Could not save.') }),
        onFinish: () => (rotating.value = null),
    });
};

// ---- Resolver validation (node-config `recursion` + `logging` at the chosen scope, C6) ----
const recursion = useForm({ scope: 'global', config: nodeSection('recursion', props.resolverValidation.recursion) });
const ntas = ref(toLines(recursion.config.negative_trust_anchors));
const logFailures = ref(props.resolverValidation.log_dnssec_failures ?? true);
const validationError = ref<string | null>(null);
const savingValidation = ref(false);
let initialLogFailures = logFailures.value;
const scope = ref('global');
const scopeBar = ref<InstanceType<typeof NodeScopeSelect> | null>(null);
const overridden = ref(false);
const loadValidation = async () => {
    validationError.value = null;
    try {
        const [r, l] = await Promise.all([fetchNodeSection('recursion', scope.value), fetchNodeSection('logging', scope.value)]);
        overridden.value = r !== null || l !== null;
        recursion.defaults({ scope: scope.value, config: nodeSection('recursion', r) });
        recursion.reset();
        recursion.clearErrors();
        ntas.value = toLines(recursion.config.negative_trust_anchors);
        logFailures.value = initialLogFailures = Boolean(nodeSection('logging', l).log_dnssec_failures);
    } catch {
        validationError.value = trans('Could not load the node configuration of this scope.');
    }
};
watch(scope, loadValidation);
// Only changed sections are written: saving one pins the whole section globally (over the nodes' TOML).
const saveValidation = async () => {
    savingValidation.value = true;
    validationError.value = null;
    recursion.config.negative_trust_anchors = fromLines(ntas.value);
    try {
        // `logging` is sent whole: start from its current global value, not only the field shown here.
        const logging = logFailures.value === initialLogFailures ? null : { ...nodeSection('logging', await fetchNodeSection('logging', scope.value)), log_dnssec_failures: logFailures.value };
        const done = () => {
            savingValidation.value = false;
            overridden.value = true;
            initialLogFailures = logFailures.value;
            void scopeBar.value?.refresh();
        };
        const putLogging = () =>
            logging
                ? router.put('/settings/node-config/logging', { scope: scope.value, config: logging }, { ...options, onSuccess: done, onError: (e) => ((validationError.value = Object.values(e)[0] ?? null), (savingValidation.value = false)) })
                : done();
        if (recursion.isDirty) recursion.put('/settings/node-config/recursion', { ...options, onSuccess: putLogging, onError: () => (savingValidation.value = false) });
        else putLogging();
    } catch {
        validationError.value = trans('Could not read the current logging settings.');
        savingValidation.value = false;
    }
};
const ntaErrors = () => Object.entries(recursion.errors as Record<string, string>).filter(([k]) => k.startsWith('config.negative_trust_anchors')).map(([, m]) => m);

// ---- EPP registries (C35): the password is write-only (blank on edit = keep) ----
const eppDialog = ref<HTMLDialogElement | null>(null);
const eppEditing = ref<EppRegistry | null>(null);
const epp = useForm({ name: '', host: '', port: 700, username: '', password: '', suffixes: '' });
const openEpp = (row: EppRegistry | null) => {
    eppEditing.value = row;
    epp.defaults({ name: row?.name ?? '', host: row?.host ?? '', port: row?.port ?? 700, username: row?.username ?? '', password: '', suffixes: toLines(row?.suffixes) });
    epp.reset();
    epp.clearErrors();
    eppDialog.value?.showModal();
};
const saveEpp = () => {
    const done = { ...options, onSuccess: () => eppDialog.value?.close(), onFinish: () => epp.reset('password') };
    const t = epp.transform((d) => ({ ...d, password: d.password || null, suffixes: fromLines(d.suffixes) }));
    if (eppEditing.value) t.put(`/settings/epp-registries/${eppEditing.value.id}`, done);
    else t.post('/settings/epp-registries', done);
};
const removeEpp = (row: EppRegistry) => {
    if (confirm(trans('Delete registry :name?', { name: row.name }))) router.delete(`/settings/epp-registries/${row.id}`, options);
};
const suffixErrors = () => Object.entries(epp.errors).filter(([k]) => k.startsWith('suffixes')).map(([, m]) => m);
</script>

<template>
  <Head :title="$t('DNSSEC')" />
  <AppLayout :title="$t('Settings')">
    <SettingsTabs />

    <form class="grid gap-4 xl:grid-cols-2" @submit.prevent="save">
      <section class="card border-base-300 border" aria-labelledby="policy-title">
        <div class="card-body gap-3">
          <div>
            <h2 id="policy-title" class="font-semibold">{{ $t('Default policy') }}</h2>
            <p class="text-base-content/60 text-sm">{{ $t('Used by zones signed from now on; each zone can change its own policy.') }}</p>
          </div>
          <div class="grid gap-3 sm:grid-cols-2">
            <FormField id="dp-alg" :label="$t('Algorithm')" :error="form.errors.algorithm">
              <select id="dp-alg" v-model.number="form.algorithm" class="select w-full">
                <option v-for="a in algorithms" :key="a" :value="a">{{ a }} · {{ algorithmNames[a] ?? a }}</option>
              </select>
            </FormField>
            <FormField id="dp-model" :label="$t('Keys')" :error="form.errors.key_model">
              <select id="dp-model" v-model="form.key_model" class="select w-full">
                <option v-for="m in keyModels" :key="m.value" :value="m.value">{{ $t(m.label) }}</option>
              </select>
            </FormField>
            <FormField id="dp-denial" :label="$t('Denial of existence')" :error="form.errors.denial">
              <select id="dp-denial" v-model="form.denial" class="select w-full">
                <option v-for="d in denials" :key="d.value" :value="d.value">{{ d.label }}</option>
              </select>
            </FormField>
            <FormField v-if="form.denial !== 'nsec'" id="dp-iter" :label="$t('NSEC3 iterations')" :error="form.errors.nsec3_iterations">
              <input id="dp-iter" v-model.number="form.nsec3_iterations" type="number" min="0" max="500" class="input w-full font-mono" required />
            </FormField>
            <FormField id="dp-digest" :label="$t('DS digest')" :error="form.errors.ds_digest">
              <select id="dp-digest" v-model.number="form.ds_digest" class="select w-full">
                <option :value="2">SHA-256</option>
                <option :value="4">SHA-384</option>
              </select>
            </FormField>
            <FormField id="dp-validity" :label="$t('Signature validity (days)')" :error="form.errors.signature_validity_days">
              <input id="dp-validity" v-model.number="form.signature_validity_days" type="number" min="1" max="365" class="input w-full font-mono" required />
            </FormField>
            <FormField id="dp-resign" :label="$t('Re-sign before expiry (days)')" :error="form.errors.resign_before_days">
              <input id="dp-resign" v-model.number="form.resign_before_days" type="number" min="0" max="364" class="input w-full font-mono" required />
            </FormField>
            <FormField id="dp-dnskey-ttl" :label="$t('DNSKEY TTL (s)')" :error="form.errors.dnskey_ttl">
              <input id="dp-dnskey-ttl" v-model.number="form.dnskey_ttl" type="number" min="0" max="604800" class="input w-full font-mono" required />
            </FormField>
          </div>
          <label class="flex cursor-pointer items-center gap-3 text-sm">
            <input v-model="form.sign_new_zones" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Sign new zones') }}
          </label>
        </div>
      </section>

      <div class="space-y-4">
        <section class="card border-base-300 border" aria-labelledby="rotation-title">
          <div class="card-body gap-3">
            <h2 id="rotation-title" class="font-semibold">{{ $t('Rotation') }}</h2>
            <div class="grid gap-3 sm:grid-cols-2">
              <FormField id="dp-zsk-days" :label="$t('ZSK every (days)')" :error="form.errors.zsk_rotation_days">
                <input id="dp-zsk-days" v-model.number="form.zsk_rotation_days" type="number" min="1" max="3650" class="input w-full font-mono" required />
              </FormField>
              <FormField id="dp-zsk-method" :label="$t('ZSK method')" :error="form.errors.zsk_method">
                <select id="dp-zsk-method" v-model="form.zsk_method" class="select w-full">
                  <option value="pre_publish">{{ $t('Pre-publish') }}</option>
                  <option value="double_signature">{{ $t('Double signature') }}</option>
                </select>
              </FormField>
              <FormField id="dp-ksk-days" :label="$t('KSK every (days)')" :error="form.errors.ksk_rotation_days">
                <input id="dp-ksk-days" v-model.number="form.ksk_rotation_days" type="number" min="1" max="3650" class="input w-full font-mono" required />
              </FormField>
              <FormField id="dp-ksk-method" :label="$t('KSK method')" :error="form.errors.ksk_method">
                <select id="dp-ksk-method" v-model="form.ksk_method" class="select w-full">
                  <option value="double_ds">{{ $t('Double DS') }}</option>
                  <option value="double_signature">{{ $t('Double signature') }}</option>
                </select>
              </FormField>
            </div>
            <div class="grid gap-2">
              <label class="flex cursor-pointer items-center gap-3 text-sm"><input v-model="form.auto_rotate" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Rotate automatically') }}</label>
              <label class="flex cursor-pointer items-center gap-3 text-sm"><input v-model="form.publish_cds" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Publish CDS/CDNSKEY') }}</label>
              <label class="flex cursor-pointer items-center gap-3 text-sm"><input v-model="form.wait_for_ds" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Wait for the DS at the parent before retiring the old KSK') }}</label>
            </div>
          </div>
        </section>

        <section class="card border-base-300 border" aria-labelledby="storage-title">
          <div class="card-body gap-3">
            <h2 id="storage-title" class="font-semibold">{{ $t('KSK storage') }}</h2>
            <div class="grid gap-2" role="radiogroup" :aria-label="$t('KSK storage')">
              <label v-for="s in storages" :key="s" class="border-base-300 flex cursor-pointer items-start gap-3 rounded-lg border p-3 text-sm" :class="{ 'border-primary bg-primary/5': form.key_storage === s }">
                <input v-model="form.key_storage" type="radio" class="radio radio-primary radio-sm mt-0.5" :value="s" />
                <span>
                  <span class="block font-medium">{{ $t(storageLabels[s]?.label ?? s) }}</span>
                  <span class="text-base-content/60 block text-xs">{{ storageLabels[s] ? $t(storageLabels[s].hint) : '' }}</span>
                </span>
              </label>
            </div>
            <p v-if="form.errors.key_storage" class="text-error text-xs" role="alert">{{ form.errors.key_storage }}</p>
            <div class="flex justify-end">
              <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing || !form.isDirty"><Save class="size-4" :stroke-width="1.5" /> {{ $t('Save') }}</button>
            </div>
          </div>
        </section>
      </div>
    </form>

    <section class="card border-base-300 mt-4 border" aria-labelledby="keys-title">
      <div class="card-body gap-3">
        <h2 id="keys-title" class="font-semibold">{{ $t('Active keys') }}</h2>
        <div class="overflow-x-auto">
          <table class="table table-sm">
            <thead>
              <tr>
                <th>{{ $t('Zone') }}</th>
                <th>{{ $t('Role') }}</th>
                <th>{{ $t('Algorithm') }}</th>
                <th>{{ $t('Tag') }}</th>
                <th>{{ $t('State') }}</th>
                <th>{{ $t('Storage') }}</th>
                <th>{{ $t('Age') }}</th>
                <th>{{ $t('Next rotation') }}</th>
                <th><span class="sr-only">{{ $t('Actions') }}</span></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="k in keys" :key="k.id" class="hover">
                <td><Link :href="`/zones/${k.zone_id}`" class="link link-hover font-mono text-sm">{{ k.zone }}</Link></td>
                <td><span class="badge badge-soft badge-sm uppercase">{{ k.role }}</span></td>
                <td class="font-mono text-xs">{{ algorithmNames[k.algorithm] ?? k.algorithm }}</td>
                <td class="font-mono text-sm">{{ k.key_tag }}</td>
                <td><span class="badge badge-soft badge-sm" :class="k.state === 'active' ? 'badge-success' : k.state === 'ds_only' ? 'badge-warning' : 'badge-info'">{{ $t(k.state === 'active' ? 'Active' : k.state === 'ds_only' ? 'dnssec.ds_only' : 'Published') }}</span></td>
                <td class="text-sm">
                  {{ $t(storageLabels[k.storage]?.label ?? k.storage) }}
                  <span v-if="k.label" class="text-base-content/60 block font-mono text-xs">{{ k.label }}</span>
                </td>
                <td class="font-mono text-sm">{{ $t(':count d', { count: String(k.age_days) }) }}</td>
                <td class="font-mono text-xs">{{ date(k.next_rotation_at) }}</td>
                <td class="text-right">
                  <button class="btn btn-text btn-xs whitespace-nowrap" :disabled="rotating === k.id" @click="rotate(k)">
                    <RefreshCw class="size-4" :class="{ 'animate-spin': rotating === k.id }" :stroke-width="1.5" /> {{ $t('Rotate now') }}
                  </button>
                  <p v-if="rotateError[k.id]" class="text-error max-w-56 text-left text-xs" role="alert">{{ rotateError[k.id] }}</p>
                </td>
              </tr>
              <tr v-if="!keys.length">
                <td colspan="9" class="text-base-content/60 py-6 text-center">{{ $t('No signed zones yet.') }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <div class="mt-4 grid gap-4 xl:grid-cols-2">
      <form class="card border-base-300 border" aria-labelledby="validation-title" @submit.prevent="saveValidation">
        <div class="card-body gap-3">
          <div>
            <h2 id="validation-title" class="font-semibold">{{ $t('Validation on the resolvers') }}</h2>
            <p class="text-base-content/60 text-sm">{{ $t('Node configuration of the magic-dnsd resolvers at the chosen scope.') }}</p>
          </div>
          <NodeScopeSelect ref="scopeBar" v-model="scope" :sections="['recursion', 'logging']" :overridden="overridden" @reset="loadValidation" />
          <label class="flex cursor-pointer items-center gap-3 text-sm">
            <input v-model="recursion.config.dnssec_validation" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Validate DNSSEC') }}
          </label>
          <label class="flex cursor-pointer items-center gap-3 text-sm">
            <input v-model="logFailures" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Log validation failures (EDE)') }}
          </label>
          <label class="flex items-center gap-3 text-sm">
            <input type="checkbox" class="switch switch-primary switch-sm" checked disabled aria-describedby="dv-rfc5011" /> {{ $t('Root trust anchor with RFC 5011 automatic updates') }}
          </label>
          <p id="dv-rfc5011" class="text-base-content/60 -mt-2 text-xs">{{ $t('Always on in magic-dnsd: a new root key is trusted after the 30-day hold-down.') }}</p>
          <FormField id="dv-nta" :label="$t('Negative trust anchors (one domain per line)')">
            <textarea id="dv-nta" v-model="ntas" rows="3" class="textarea w-full font-mono text-sm" spellcheck="false" placeholder="broken.example." />
            <p v-for="m in ntaErrors()" :key="m" class="text-error mt-1 text-xs" role="alert">{{ m }}</p>
          </FormField>
          <p v-if="validationError" class="text-error text-xs" role="alert">{{ validationError }}</p>
          <div class="flex justify-end">
            <button type="submit" class="btn btn-primary btn-sm" :disabled="savingValidation"><Save class="size-4" :stroke-width="1.5" /> {{ $t('Save') }}</button>
          </div>
        </div>
      </form>

      <section class="card border-base-300 border" aria-labelledby="epp-title">
        <div class="card-body gap-3">
          <div class="flex flex-wrap items-start gap-2">
            <div class="flex-1">
              <h2 id="epp-title" class="font-semibold">{{ $t('Domain registries (EPP)') }}</h2>
              <p class="text-base-content/60 text-sm">{{ $t('Used by "Submit DS" on the zone page for zones under these suffixes.') }}</p>
            </div>
            <button type="button" class="btn btn-soft btn-sm" @click="openEpp(null)"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('New registry') }}</button>
          </div>
          <ul class="divide-base-300 divide-y">
            <li v-for="r in eppRegistries" :key="r.id" class="flex items-start gap-3 py-2">
              <div class="min-w-0 flex-1">
                <p class="font-medium">{{ r.name }}</p>
                <p class="text-base-content/60 truncate font-mono text-xs">{{ r.username }}@{{ r.host }}:{{ r.port }} · {{ r.suffixes.join(', ') }}</p>
                <p class="text-base-content/60 text-xs">{{ $t('Last used') }}: {{ date(r.last_used_at) }}</p>
                <p v-if="r.last_error" class="text-error flex items-center gap-1 text-xs"><TriangleAlert class="size-3.5 shrink-0" :stroke-width="1.5" /> {{ r.last_error }}</p>
              </div>
              <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit :name', { name: r.name })" @click="openEpp(r)"><Pencil class="size-4" :stroke-width="1.5" /></button>
              <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete :name', { name: r.name })" @click="removeEpp(r)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
            </li>
            <li v-if="!eppRegistries.length" class="text-base-content/60 py-4 text-center text-sm">{{ $t('No registries configured.') }}</li>
          </ul>
        </div>
      </section>
    </div>

    <dialog ref="eppDialog" class="bg-base-100 text-base-content m-auto w-full max-w-md rounded-[13px] p-0 backdrop:bg-black/40" aria-labelledby="epp-dialog-title">
      <form class="space-y-3 p-5" @submit.prevent="saveEpp">
        <h2 id="epp-dialog-title" class="text-lg font-semibold">{{ eppEditing ? $t('Edit registry') : $t('New registry') }}</h2>
        <FormField id="epp-name" :label="$t('Name')" :error="epp.errors.name">
          <input id="epp-name" v-model="epp.name" class="input w-full" maxlength="120" required />
        </FormField>
        <div class="grid grid-cols-[1fr_6rem] gap-3">
          <FormField id="epp-host" :label="$t('Host')" :error="epp.errors.host">
            <input id="epp-host" v-model="epp.host" class="input w-full font-mono" maxlength="255" placeholder="epp.registry.example" required />
          </FormField>
          <FormField id="epp-port" :label="$t('Port')" :error="epp.errors.port">
            <input id="epp-port" v-model.number="epp.port" type="number" min="1" max="65535" class="input w-full font-mono" required />
          </FormField>
        </div>
        <FormField id="epp-user" :label="$t('Username')" :error="epp.errors.username">
          <input id="epp-user" v-model="epp.username" class="input w-full font-mono" maxlength="120" autocomplete="off" required />
        </FormField>
        <FormField id="epp-pass" :label="$t('Password')" :error="epp.errors.password">
          <input id="epp-pass" v-model="epp.password" type="password" class="input w-full" maxlength="255" autocomplete="new-password" :required="!eppEditing" :placeholder="eppEditing ? $t('Leave blank to keep the current one') : ''" />
        </FormField>
        <FormField id="epp-suffixes" :label="$t('Suffixes (one per line)')">
          <textarea id="epp-suffixes" v-model="epp.suffixes" rows="3" class="textarea w-full font-mono text-sm" placeholder="br." spellcheck="false" required />
          <p v-for="m in suffixErrors()" :key="m" class="text-error mt-1 text-xs" role="alert">{{ m }}</p>
        </FormField>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="eppDialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="epp.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
