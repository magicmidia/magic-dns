<script setup lang="ts">
import { router, useForm } from '@inertiajs/vue3';
import { useClipboard } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { Copy, KeyRound, RefreshCw, Send, ShieldCheck, Upload, X } from 'lucide-vue-next';
import { computed, ref } from 'vue';
import FormField from '@/Components/FormField.vue';

export interface DnssecKeyRow {
    id: string;
    role: 'ksk' | 'zsk' | 'csk';
    algorithm: number;
    key_tag: number;
    state: 'published' | 'active' | 'ds_only' | 'retired';
    published_at: string | null;
    activated_at: string | null;
    inactive_at: string | null;
    retired_at?: string | null;
    /** database | pkcs11 | offline (C35); label = HSM object label. */
    storage?: string;
    label?: string | null;
}

export interface DnssecPolicyValues {
    algorithm: number;
    key_model: 'ksk_zsk' | 'csk';
    denial: 'nsec' | 'nsec3' | 'nsec3_optout';
    nsec3_iterations: number;
    signature_validity_days: number;
    resign_before_days: number;
    dnskey_ttl: number;
    publish_cds: boolean;
    key_storage: 'database' | 'pkcs11' | 'offline';
}

const props = defineProps<{
    zoneId: string;
    enabled: boolean;
    policy: DnssecPolicyValues;
    ds: string[];
    dsSha384: string[];
    dsSubmittedAt: string | null;
    keys: DnssecKeyRow[];
    /** DS published by linked external engines that sign the zone themselves (PowerDNS Auth). */
    external: { node: string; ds: string[] }[];
    canEdit: boolean;
}>();

const options = { preserveScroll: true };
const algorithms = [
    { value: 8, label: 'RSA/SHA-256 (8)' },
    { value: 13, label: 'ECDSA P-256 / SHA-256 (13)' },
    { value: 14, label: 'ECDSA P-384 / SHA-384 (14)' },
    { value: 15, label: 'Ed25519 (15)' },
];
const storageLabels: Record<string, string> = { database: 'Encrypted file', pkcs11: 'HSM (PKCS#11)', offline: 'Offline KSK' };
const form = useForm({ ...props.policy });
const { copy, copied } = useClipboard();
const rolling = computed(() => props.keys.filter((k) => k.role === 'ksk' && k.state === 'active').length > 1);
const live = computed(() => props.keys.filter((k) => k.state !== 'retired'));
const stateBadge: Record<DnssecKeyRow['state'], string> = { active: 'badge-success', published: 'badge-info', ds_only: 'badge-warning', retired: '' };
// Automatic Double-DS KSK rollover (RFC 7583 §3.3.2): the KSK whose DS is at the parent but not in the DNSKEY RRset.
const doubleDs = computed(() => props.keys.find((k) => k.state === 'ds_only') ?? null);
const date = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleDateString() : '—');
const errors = computed(() => form.errors as Record<string, string | undefined>);

// Algorithm, key model and storage need fresh keys: the backend only takes them while the zone is unsigned.
const savePolicy = () =>
    form.transform((d) => (props.enabled ? { ...d, algorithm: props.policy.algorithm, key_model: props.policy.key_model, key_storage: props.policy.key_storage } : d)).put(`/zones/${props.zoneId}/dnssec/policy`, options);
const enable = () => router.post(`/zones/${props.zoneId}/dnssec`, { enabled: true }, options);
const disable = () => {
    if (confirm(trans('Disable DNSSEC? Remove the DS at the registrar first, or validating resolvers will fail to resolve this zone.'))) {
        router.post(`/zones/${props.zoneId}/dnssec`, { enabled: false }, options);
    }
};
const startRollover = () => {
    if (confirm(trans('Start a KSK rollover? A second KSK is published and a new DS appears for the registrar.'))) {
        router.post(`/zones/${props.zoneId}/dnssec/ksk-rollover`, {}, options);
    }
};
const confirmRollover = () => {
    if (confirm(trans('Confirm that the registrar now has the new DS? The old KSK will be removed.'))) {
        router.post(`/zones/${props.zoneId}/dnssec/ksk-rollover/confirm`, {}, options);
    }
};
const actionError = ref<string | null>(null);
const onError = { ...options, onError: (e: Record<string, string>) => (actionError.value = Object.values(e)[0] ?? null), onSuccess: () => (actionError.value = null) };
const rotateZsk = () => {
    if (confirm(trans('Rotate the ZSK now? A new key is pre-published and takes over after the DNSKEY TTL.'))) {
        router.post(`/zones/${props.zoneId}/dnssec/rotate`, { role: 'zsk' }, onError);
    }
};
const submitDs = () => router.post(`/zones/${props.zoneId}/dnssec/submit-ds`, {}, onError);

// Offline KSK / HSM key label import and the offline RRSIG over the DNSKEY set (docs/16 C35, §8-5).
const keyDialog = ref<HTMLDialogElement | null>(null);
const keyForm = useForm({ storage: props.policy.key_storage === 'pkcs11' ? 'pkcs11' : 'offline', dnskey: '', label: '' });
const importKey = () =>
    keyForm
        .transform((d) => ({ ...d, label: d.storage === 'pkcs11' ? d.label || null : null }))
        .post(`/zones/${props.zoneId}/dnssec/keys`, { ...options, onSuccess: () => (keyDialog.value?.close(), keyForm.reset()) });
const sigDialog = ref<HTMLDialogElement | null>(null);
const sigForm = useForm({ rrsig: '' });
const importSignature = () => sigForm.post(`/zones/${props.zoneId}/dnssec/offline-signatures`, { ...options, onSuccess: () => (sigDialog.value?.close(), sigForm.reset()) });
</script>

<template>
  <div class="card border-base-300 border">
    <div class="card-body gap-3 text-sm">
      <h3 class="flex items-center gap-1 font-medium">
        <ShieldCheck class="size-4" :stroke-width="1.5" /> DNSSEC
        <span class="badge badge-soft badge-sm ml-auto" :class="{ 'badge-success': enabled }">{{ enabled ? $t('Signed') : $t('Unsigned') }}</span>
      </h3>

      <details v-if="canEdit" :open="!enabled" class="group">
        <summary class="cursor-pointer text-xs font-medium">{{ $t('Signing policy') }}</summary>
        <form class="mt-2 space-y-2" @submit.prevent="savePolicy">
          <FormField id="dnssec-alg" :label="$t('Algorithm')" :error="errors.algorithm">
            <select id="dnssec-alg" v-model.number="form.algorithm" class="select select-sm w-full" :disabled="enabled">
              <option v-for="a in algorithms" :key="a.value" :value="a.value">{{ a.label }}</option>
            </select>
          </FormField>
          <div class="grid grid-cols-2 gap-2">
            <FormField id="dnssec-model" :label="$t('Keys')" :error="errors.key_model">
              <select id="dnssec-model" v-model="form.key_model" class="select select-sm w-full" :disabled="enabled">
                <option value="ksk_zsk">KSK + ZSK</option>
                <option value="csk">CSK</option>
              </select>
            </FormField>
            <FormField id="dnssec-storage" :label="$t('KSK storage')" :error="errors.key_storage">
              <select id="dnssec-storage" v-model="form.key_storage" class="select select-sm w-full" :disabled="enabled">
                <option v-for="(label, value) in storageLabels" :key="value" :value="value">{{ $t(label) }}</option>
              </select>
            </FormField>
          </div>
          <div class="grid grid-cols-2 gap-2">
            <FormField id="dnssec-denial" :label="$t('Denial of existence')" :error="errors.denial">
              <select id="dnssec-denial" v-model="form.denial" class="select select-sm w-full">
                <option value="nsec">NSEC</option>
                <option value="nsec3">NSEC3</option>
                <option value="nsec3_optout">{{ $t('NSEC3 opt-out') }}</option>
              </select>
            </FormField>
            <FormField v-if="form.denial !== 'nsec'" id="dnssec-iter" :label="$t('Iterations')" :error="errors.nsec3_iterations">
              <input id="dnssec-iter" v-model.number="form.nsec3_iterations" type="number" min="0" max="500" class="input input-sm w-full font-mono" />
            </FormField>
          </div>
          <div class="grid grid-cols-3 gap-2">
            <FormField id="dnssec-validity" :label="$t('Validity (days)')" :error="errors.signature_validity_days">
              <input id="dnssec-validity" v-model.number="form.signature_validity_days" type="number" min="1" max="365" class="input input-sm w-full font-mono" />
            </FormField>
            <FormField id="dnssec-resign" :label="$t('Re-sign before (days)')" :error="errors.resign_before_days">
              <input id="dnssec-resign" v-model.number="form.resign_before_days" type="number" min="0" max="364" class="input input-sm w-full font-mono" />
            </FormField>
            <FormField id="dnssec-ttl" :label="$t('DNSKEY TTL')" :error="errors.dnskey_ttl">
              <input id="dnssec-ttl" v-model.number="form.dnskey_ttl" type="number" min="0" class="input input-sm w-full font-mono" />
            </FormField>
          </div>
          <label class="flex cursor-pointer items-center gap-2"><input v-model="form.publish_cds" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Publish CDS/CDNSKEY') }}</label>
          <p v-if="enabled" class="text-base-content/60 text-xs">{{ $t('Algorithm, key model and storage change only while the zone is unsigned.') }}</p>
          <div class="flex justify-end">
            <button type="submit" class="btn btn-soft btn-sm" :disabled="form.processing || !form.isDirty">{{ $t('Save policy') }}</button>
          </div>
        </form>
      </details>

      <div v-if="canEdit" class="flex flex-wrap justify-end gap-2">
        <button v-if="enabled" type="button" class="btn btn-soft btn-error btn-sm" @click="disable">{{ $t('Disable') }}</button>
        <button v-else type="button" class="btn btn-primary btn-sm" :disabled="form.isDirty" :title="form.isDirty ? $t('Save the policy first.') : undefined" @click="enable">{{ $t('Enable DNSSEC') }}</button>
      </div>
      <p v-if="errors.dnssec" class="text-error text-xs" role="alert">{{ errors.dnssec }}</p>

      <template v-if="enabled">
        <div v-for="set in [{ label: 'DS SHA-256', records: ds }, { label: 'DS SHA-384', records: dsSha384 }]" :key="set.label" class="space-y-1">
          <p class="text-base-content/70 text-xs">{{ set.label }} · {{ $t('for the registrar (parent zone)') }}</p>
          <div v-for="record in set.records" :key="record" class="bg-base-200 flex items-start gap-2 rounded-lg p-2">
            <code class="min-w-0 flex-1 break-all font-mono text-xs">{{ record }}</code>
            <button type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('Copy :what', { what: set.label })" @click="copy(record)">
              <Copy class="size-4" :stroke-width="1.5" />
            </button>
          </div>
          <p v-if="!set.records.length" class="text-base-content/60 text-xs">—</p>
        </div>
        <p v-if="copied" class="text-success text-xs" role="status">{{ $t('Copied.') }}</p>

        <div v-if="canEdit" class="space-y-2">
          <button type="button" class="btn btn-soft btn-sm w-full" @click="submitDs"><Send class="size-4" :stroke-width="1.5" /> {{ $t('Send DS to the registry (EPP)') }}</button>
          <p class="text-base-content/60 text-xs">{{ $t('Last sent') }}: <span class="font-mono">{{ date(dsSubmittedAt) }}</span></p>
          <p v-if="doubleDs && !doubleDs.inactive_at" class="text-warning text-xs" role="status">
            {{ $t('Double-DS KSK rollover: give the parent the DS set above, with KSK :tag. The new key enters the zone once the parent publishes its DS.', { tag: String(doubleDs.key_tag) }) }}
          </p>
          <p v-else-if="doubleDs" class="text-warning text-xs" role="status">
            {{ $t('Double-DS KSK rollover: KSK :tag left the zone. Remove its DS from the parent after the DNSKEY TTL.', { tag: String(doubleDs.key_tag) }) }}
          </p>
          <template v-if="rolling">
            <p class="text-warning text-xs">{{ $t('KSK rollover in progress: give the registrar the newest DS, wait for the parent TTL, then confirm.') }}</p>
            <button type="button" class="btn btn-soft btn-warning btn-sm w-full" @click="confirmRollover">{{ $t('Confirm DS updated') }}</button>
          </template>
          <div v-else class="grid grid-cols-2 gap-2">
            <button v-if="!doubleDs" type="button" class="btn btn-soft btn-sm" @click="startRollover"><RefreshCw class="size-4" :stroke-width="1.5" /> {{ $t('Roll KSK') }}</button>
            <button v-if="policy.key_model !== 'csk'" type="button" class="btn btn-soft btn-sm" @click="rotateZsk"><RefreshCw class="size-4" :stroke-width="1.5" /> {{ $t('Rotate ZSK now') }}</button>
          </div>
          <div v-if="policy.key_storage !== 'database'" class="grid grid-cols-2 gap-2">
            <button type="button" class="btn btn-soft btn-sm" @click="keyDialog?.showModal()"><Upload class="size-4" :stroke-width="1.5" /> {{ $t('Import KSK') }}</button>
            <button v-if="policy.key_storage === 'offline'" type="button" class="btn btn-soft btn-sm" @click="sigDialog?.showModal()"><Upload class="size-4" :stroke-width="1.5" /> {{ $t('Import RRSIG') }}</button>
          </div>
          <p v-if="actionError" class="text-error text-xs" role="alert">{{ actionError }}</p>
        </div>

        <table class="table table-xs">
          <thead>
            <tr>
              <th>{{ $t('Key') }}</th>
              <th>{{ $t('State') }}</th>
              <th>{{ $t('Since') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="k in live" :key="k.id">
              <td class="font-mono">
                <KeyRound class="inline size-3" :stroke-width="1.5" /> {{ k.role.toUpperCase() }} {{ k.key_tag }}
                <span v-if="k.storage && k.storage !== 'database'" class="badge badge-soft badge-xs ml-1 font-sans" :title="k.label ?? undefined">{{ $t(storageLabels[k.storage] ?? k.storage) }}</span>
              </td>
              <td>
                <span class="badge badge-soft badge-xs" :class="stateBadge[k.state]">{{ $t(`dnssec.${k.state}`) }}</span>
                <span v-if="k.inactive_at" class="text-base-content/60 ml-1 text-xs">{{ $t('leaving') }}</span>
              </td>
              <td class="font-mono text-xs">{{ date(k.inactive_at ?? k.activated_at ?? k.published_at) }}</td>
            </tr>
          </tbody>
        </table>
      </template>

      <div v-for="engine in external" :key="engine.node" class="space-y-1">
        <p class="text-base-content/70 text-xs">{{ $t('DS published by the external node :node:', { node: engine.node }) }}</p>
        <div v-for="record in engine.ds" :key="record" class="bg-base-200 flex items-start gap-2 rounded-lg p-2">
          <code class="min-w-0 flex-1 break-all font-mono text-xs">{{ record }}</code>
          <button type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('Copy')" @click="copy(record)">
            <Copy class="size-4" :stroke-width="1.5" />
          </button>
        </div>
      </div>
    </div>

    <dialog ref="keyDialog" class="bg-base-100 text-base-content m-auto w-full max-w-lg rounded-[13px] p-0 backdrop:bg-black/40" aria-labelledby="ksk-import-title">
      <form class="space-y-3 p-5" @submit.prevent="importKey">
        <div class="flex items-start gap-2">
          <h2 id="ksk-import-title" class="flex-1 text-lg font-semibold">{{ $t('Import KSK') }}</h2>
          <button type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Close')" @click="keyDialog?.close()"><X class="size-4" :stroke-width="1.5" /></button>
        </div>
        <FormField id="ksk-storage" :label="$t('KSK storage')" :error="keyForm.errors.storage">
          <select id="ksk-storage" v-model="keyForm.storage" class="select w-full">
            <option value="offline">{{ $t('Offline KSK') }}</option>
            <option value="pkcs11">{{ $t('HSM (PKCS#11)') }}</option>
          </select>
        </FormField>
        <FormField v-if="keyForm.storage === 'pkcs11'" id="ksk-label" :label="$t('HSM key label')" :error="keyForm.errors.label">
          <input id="ksk-label" v-model="keyForm.label" class="input w-full font-mono" maxlength="255" required />
        </FormField>
        <FormField id="ksk-dnskey" label="DNSKEY" :error="keyForm.errors.dnskey">
          <textarea id="ksk-dnskey" v-model="keyForm.dnskey" rows="4" class="textarea w-full font-mono text-xs" spellcheck="false" placeholder="257 3 13 base64…" required />
        </FormField>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn btn-text btn-sm" @click="keyDialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="keyForm.processing">{{ $t('Import') }}</button>
        </div>
      </form>
    </dialog>

    <dialog ref="sigDialog" class="bg-base-100 text-base-content m-auto w-full max-w-lg rounded-[13px] p-0 backdrop:bg-black/40" aria-labelledby="rrsig-import-title">
      <form class="space-y-3 p-5" @submit.prevent="importSignature">
        <div class="flex items-start gap-2">
          <h2 id="rrsig-import-title" class="flex-1 text-lg font-semibold">{{ $t('Import RRSIG') }}</h2>
          <button type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Close')" @click="sigDialog?.close()"><X class="size-4" :stroke-width="1.5" /></button>
        </div>
        <p class="text-base-content/60 text-xs">{{ $t('RRSIG over the DNSKEY set, signed with the offline KSK.') }}</p>
        <FormField id="rrsig-value" label="RRSIG" :error="sigForm.errors.rrsig">
          <textarea id="rrsig-value" v-model="sigForm.rrsig" rows="5" class="textarea w-full font-mono text-xs" spellcheck="false" placeholder="DNSKEY 13 2 3600 …" required />
        </FormField>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn btn-text btn-sm" @click="sigDialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="sigForm.processing">{{ $t('Import') }}</button>
        </div>
      </form>
    </dialog>
  </div>
</template>
