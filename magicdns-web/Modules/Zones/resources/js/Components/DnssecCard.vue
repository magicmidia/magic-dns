<script setup lang="ts">
import { router, useForm } from '@inertiajs/vue3';
import { useClipboard } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { Copy, KeyRound, RefreshCw, ShieldCheck } from 'lucide-vue-next';
import { computed } from 'vue';
import FormField from '@/Components/FormField.vue';

export interface DnssecKeyRow {
    id: string;
    role: 'ksk' | 'zsk';
    algorithm: number;
    key_tag: number;
    state: 'published' | 'active' | 'retired';
    published_at: string | null;
    activated_at: string | null;
    inactive_at: string | null;
    retired_at: string | null;
}

const props = defineProps<{
    zoneId: string;
    enabled: boolean;
    algorithm: number;
    denial: string;
    ds: string[];
    keys: DnssecKeyRow[];
    /** DS published by linked external engines that sign the zone themselves (PowerDNS Auth). */
    external: { node: string; ds: string[] }[];
    canEdit: boolean;
}>();

const options = { preserveScroll: true };
const algorithms = [
    { value: 13, label: 'ECDSA P-256 / SHA-256 (13)' },
    { value: 15, label: 'Ed25519 (15)' },
];
const form = useForm({ enabled: true, algorithm: props.algorithm, denial: props.denial });
const { copy, copied } = useClipboard();
const rolling = computed(() => props.keys.filter((k) => k.role === 'ksk' && k.state === 'active').length > 1);
const live = computed(() => props.keys.filter((k) => k.state !== 'retired'));
const stateBadge: Record<DnssecKeyRow['state'], string> = { active: 'badge-success', published: 'badge-info', retired: '' };
const date = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString() : '—');

const save = () => form.post(`/zones/${props.zoneId}/dnssec`, options);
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
</script>

<template>
  <div class="card border-base-300 border">
    <div class="card-body gap-3 text-sm">
      <h3 class="flex items-center gap-1 font-medium">
        <ShieldCheck class="size-4" :stroke-width="1.5" /> DNSSEC
        <span class="badge badge-soft badge-sm ml-auto" :class="{ 'badge-success': enabled }">{{ enabled ? $t('Signed') : $t('Unsigned') }}</span>
      </h3>

      <form v-if="canEdit" class="space-y-2" @submit.prevent="save">
        <FormField id="dnssec-alg" :label="$t('Algorithm')" :error="form.errors.algorithm">
          <select id="dnssec-alg" v-model.number="form.algorithm" class="select select-sm w-full" :disabled="enabled">
            <option v-for="a in algorithms" :key="a.value" :value="a.value">{{ a.label }}</option>
          </select>
        </FormField>
        <FormField id="dnssec-denial" :label="$t('Denial of existence')" :error="form.errors.denial">
          <select id="dnssec-denial" v-model="form.denial" class="select select-sm w-full">
            <option value="nsec3">{{ $t('NSEC3 (no iterations, no salt)') }}</option>
            <option value="nsec">NSEC</option>
          </select>
        </FormField>
        <p v-if="(form.errors as Record<string, string | undefined>).dnssec" class="text-error text-xs" role="alert">{{ (form.errors as Record<string, string | undefined>).dnssec }}</p>
        <div class="flex flex-wrap justify-end gap-2">
          <button v-if="enabled" type="button" class="btn btn-soft btn-error btn-sm" @click="disable">{{ $t('Disable') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ enabled ? $t('Save') : $t('Enable DNSSEC') }}</button>
        </div>
      </form>

      <template v-if="enabled">
        <div class="space-y-1">
          <p class="text-base-content/70 text-xs">{{ $t('DS record for the registrar (parent zone):') }}</p>
          <div v-for="record in ds" :key="record" class="bg-base-200 flex items-start gap-2 rounded-lg p-2">
            <code class="min-w-0 flex-1 break-all font-mono text-xs">{{ record }}</code>
            <button type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('Copy')" @click="copy(record)">
              <Copy class="size-4" :stroke-width="1.5" />
            </button>
          </div>
          <p v-if="copied" class="text-success text-xs" role="status">{{ $t('Copied.') }}</p>
        </div>

        <div v-if="canEdit" class="space-y-1">
          <template v-if="rolling">
            <p class="text-warning text-xs">{{ $t('KSK rollover in progress: give the registrar the newest DS, wait for the parent TTL, then confirm.') }}</p>
            <button type="button" class="btn btn-soft btn-warning btn-sm w-full" @click="confirmRollover">{{ $t('Confirm DS updated') }}</button>
          </template>
          <button v-else type="button" class="btn btn-soft btn-sm w-full" @click="startRollover">
            <RefreshCw class="size-4" :stroke-width="1.5" /> {{ $t('Roll KSK') }}
          </button>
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
              <td class="font-mono"><KeyRound class="inline size-3" :stroke-width="1.5" /> {{ k.role.toUpperCase() }} {{ k.key_tag }}</td>
              <td>
                <span class="badge badge-soft badge-xs" :class="stateBadge[k.state]">{{ $t(`dnssec.${k.state}`) }}</span>
                <span v-if="k.inactive_at" class="text-base-content/60 ml-1 text-xs">{{ $t('leaving') }}</span>
              </td>
              <td class="font-mono text-xs">{{ date(k.inactive_at ?? k.activated_at ?? k.published_at) }}</td>
            </tr>
          </tbody>
        </table>
        <p class="text-base-content/60 text-xs">{{ $t('ZSKs roll automatically every 90 days; signatures are refreshed every 3 days.') }}</p>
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
  </div>
</template>
