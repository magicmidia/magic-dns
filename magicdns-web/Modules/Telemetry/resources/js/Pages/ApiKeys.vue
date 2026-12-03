<script setup lang="ts">
import { Head, router, useForm } from '@inertiajs/vue3';
import { useClipboard } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { Ban, Copy, Pencil, Plus, Trash2, X } from 'lucide-vue-next';
import { ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import IntegrationsTabs from '@/Components/IntegrationsTabs.vue';
import { fromLines, toLines } from '@/composables/nodeConfig';
import AppLayout from '@/Layouts/AppLayout.vue';
import { relativeTime } from '../telemetryTypes';

interface ApiKey {
    id: string;
    name: string;
    prefix: string;
    type: 'public' | 'internal';
    apis: string[];
    origins: string[];
    rpm: number;
    expires_at: string | null;
    revoked_at: string | null;
    last_used_at: string | null;
    active: boolean;
}

const props = defineProps<{ keys: ApiKey[]; apis: { id: string; name: string; method: string; path: string }[] }>();

const options = { preserveScroll: true };
const apiName = (id: string) => props.apis.find((a) => a.id === id)?.name ?? id;
const scope = (key: ApiKey) => (key.apis.length ? key.apis.map(apiName).join(', ') : trans('All query APIs'));
const state = (key: ApiKey) =>
    key.revoked_at ? { label: 'Revoked', badge: 'badge-error' }
    : !key.active ? { label: 'Expired', badge: 'badge-warning' }
    : { label: 'Active', badge: 'badge-success' };

// ---- Create / edit ----
const dialog = ref<HTMLDialogElement | null>(null);
const editing = ref<ApiKey | null>(null);
const blank = () => ({ name: '', type: 'public' as 'public' | 'internal', expires_in_days: '' as number | '', apis: [] as string[], origins: '*', rpm: 600 as number | '' });
const form = useForm(blank());
const open = (key: ApiKey | null) => {
    editing.value = key;
    form.defaults(key ? { ...blank(), name: key.name, type: key.type, apis: [...key.apis], origins: toLines(key.origins), rpm: key.rpm } : blank());
    form.reset();
    form.clearErrors();
    dialog.value?.showModal();
};
const created = ref<{ id: string; prefix: string; key: string } | null>(null);
const save = () => {
    const done = {
        ...options,
        onSuccess: () => dialog.value?.close(),
        onFlash: (flash: Record<string, unknown>) => (created.value = (flash.apiKey as typeof created.value | undefined) ?? created.value),
    };
    form.transform((d) => ({ ...d, origins: fromLines(d.origins), expires_in_days: d.expires_in_days === '' ? null : d.expires_in_days }));
    if (editing.value) form.put(`/integrations/api-keys/${editing.value.id}`, done);
    else form.post('/integrations/api-keys', done);
};
const originsError = () => {
    const errors = form.errors as Record<string, string | undefined>;
    return errors.origins ?? Object.entries(errors).find(([k]) => k.startsWith('origins.'))?.[1];
};

const revoke = (key: ApiKey) => {
    if (confirm(trans('Revoke the key :name? Systems using it stop at once.', { name: key.name }))) router.post(`/integrations/api-keys/${key.id}/revoke`, {}, { ...options, onSuccess: () => dialog.value?.close() });
};
const remove = (key: ApiKey) => {
    if (confirm(trans('Delete the key :name?', { name: key.name }))) router.delete(`/integrations/api-keys/${key.id}`, { ...options, onSuccess: () => dialog.value?.close() });
};
const { copy, copied } = useClipboard();
</script>

<template>
  <Head :title="$t('API keys')" />
  <AppLayout :title="$t('Integrations & APIs')">
    <IntegrationsTabs current="/integrations/api-keys" />

    <div v-if="created" class="alert alert-soft alert-warning mb-4 flex-col items-stretch gap-2" role="alert">
      <div class="flex items-start gap-2">
        <p class="flex-1 text-sm font-medium">{{ $t('Key created: copy it now, it will not be shown again.') }}</p>
        <button type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('Close')" @click="created = null"><X class="size-4" :stroke-width="1.5" /></button>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <code class="bg-base-100 min-w-0 flex-1 break-all rounded-lg p-2 font-mono text-xs">{{ created.key }}</code>
        <button type="button" class="btn btn-soft btn-sm" @click="copy(created.key)"><Copy class="size-4" :stroke-width="1.5" /> {{ $t('Copy') }}</button>
        <span v-if="copied" class="text-success text-xs" role="status">{{ $t('Copied.') }}</span>
      </div>
      <p class="text-base-content/70 text-xs">{{ $t('Send it in the X-API-Key header.') }}</p>
    </div>

    <section class="card border-base-300 border" aria-labelledby="keys-title">
      <div class="flex flex-wrap items-start gap-2 p-4 pb-3">
        <div class="min-w-0 flex-1">
          <h2 id="keys-title" class="font-semibold">{{ $t('API keys') }}</h2>
          <p class="text-base-content/60 text-sm">{{ $t('Credentials of external systems for the query APIs. Personal automation tokens live in My profile.') }}</p>
        </div>
        <button type="button" class="btn btn-primary btn-sm" @click="open(null)"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('New key') }}</button>
      </div>
      <div class="overflow-x-auto">
        <table class="table-sm table">
          <thead>
            <tr>
              <th>{{ $t('Name') }}</th><th>{{ $t('Prefix') }}</th><th>{{ $t('Allowed APIs') }}</th><th>{{ $t('Allowed origins') }}</th>
              <th>{{ $t('Limit') }}</th><th>{{ $t('Expires') }}</th><th>{{ $t('Last used') }}</th><th>{{ $t('Status') }}</th><th><span class="sr-only">{{ $t('Actions') }}</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="key in keys" :key="key.id" :class="{ 'opacity-60': !key.active }">
              <td class="font-medium">
                {{ key.name }}
                <span v-if="key.type === 'internal'" class="badge badge-soft badge-xs ml-1">{{ $t('Internal') }}</span>
              </td>
              <td class="text-base-content/70 font-mono text-xs">{{ key.prefix }}…</td>
              <td class="max-w-56 truncate text-xs" :title="scope(key)">{{ scope(key) }}</td>
              <td class="text-base-content/70 max-w-48 truncate font-mono text-xs" :title="key.origins.join(', ')">{{ key.origins.join(', ') }}</td>
              <td class="text-base-content/70 whitespace-nowrap text-xs">{{ $t(':rpm/min', { rpm: key.rpm.toLocaleString() }) }}</td>
              <td class="text-base-content/70 whitespace-nowrap text-xs">{{ key.expires_at ? new Date(key.expires_at).toLocaleDateString() : $t('Never') }}</td>
              <td class="text-base-content/70 whitespace-nowrap text-xs">{{ key.last_used_at ? relativeTime(key.last_used_at) : '—' }}</td>
              <td><span class="badge badge-soft badge-sm" :class="state(key).badge">{{ $t(state(key).label) }}</span></td>
              <td class="whitespace-nowrap text-right">
                <button v-if="!key.revoked_at" type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit :name', { name: key.name })" @click="open(key)"><Pencil class="size-4" :stroke-width="1.5" /></button>
                <button v-if="!key.revoked_at" type="button" class="btn btn-text btn-xs btn-square text-warning" :aria-label="$t('Revoke :name', { name: key.name })" :title="$t('Revoke')" @click="revoke(key)"><Ban class="size-4" :stroke-width="1.5" /></button>
                <button v-else type="button" class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete :name', { name: key.name })" @click="remove(key)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
              </td>
            </tr>
            <tr v-if="!keys.length">
              <td colspan="9" class="text-base-content/60 py-8 text-center">{{ $t('No API keys yet.') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-xl rounded-[13px] p-0 backdrop:bg-black/40" aria-labelledby="key-form-title">
      <form class="space-y-3 p-5" @submit.prevent="save">
        <div class="flex items-center gap-2">
          <h2 id="key-form-title" class="text-lg font-semibold">{{ editing ? $t('Edit API key') : $t('New API key') }}</h2>
          <button type="button" class="btn btn-text btn-sm btn-square ml-auto" :aria-label="$t('Close')" @click="dialog?.close()"><X class="size-4" :stroke-width="1.5" /></button>
        </div>
        <FormField id="key-name" :label="$t('Name')" :error="form.errors.name">
          <input id="key-name" v-model="form.name" class="input w-full" maxlength="120" :placeholder="$t('e.g. Company website')" required />
        </FormField>
        <div v-if="!editing" class="grid gap-3 sm:grid-cols-2">
          <FormField id="key-type" :label="$t('Type')" :error="form.errors.type">
            <select id="key-type" v-model="form.type" class="select w-full">
              <option value="public">{{ $t('Public (sites and portals)') }}</option>
              <option value="internal">{{ $t('Internal (own systems)') }}</option>
            </select>
          </FormField>
          <FormField id="key-expires" :label="$t('Expires in (days, empty = never)')" :error="form.errors.expires_in_days">
            <input id="key-expires" v-model.number="form.expires_in_days" type="number" min="1" max="3650" class="input w-full font-mono" />
          </FormField>
        </div>
        <fieldset>
          <legend class="label-text mb-1 text-sm">{{ $t('Allowed APIs (none checked = all)') }}</legend>
          <div class="border-base-300 max-h-44 space-y-1 overflow-y-auto rounded-lg border p-2">
            <label v-for="api in apis" :key="api.id" class="flex cursor-pointer items-center gap-2 text-sm">
              <input v-model="form.apis" type="checkbox" :value="api.id" class="checkbox checkbox-sm" />
              <span class="truncate">{{ api.name }}</span>
              <span class="text-base-content/60 truncate font-mono text-xs">{{ api.method }} {{ api.path }}</span>
            </label>
            <p v-if="!apis.length" class="text-base-content/60 text-sm">{{ $t('No query APIs yet.') }}</p>
          </div>
          <p v-if="form.errors.apis" class="text-error mt-1 text-xs" role="alert">{{ form.errors.apis }}</p>
        </fieldset>
        <FormField id="key-origins" :label="$t('Allowed origins (one per line: *, site origin or CIDR)')" :error="originsError()">
          <textarea id="key-origins" v-model="form.origins" rows="3" class="textarea w-full font-mono text-sm" spellcheck="false" required />
        </FormField>
        <FormField id="key-rpm" :label="$t('Requests per minute')" :error="form.errors.rpm">
          <input id="key-rpm" v-model.number="form.rpm" type="number" min="1" max="100000" class="input w-full font-mono" required />
        </FormField>
        <div class="flex flex-wrap justify-end gap-2 pt-2">
          <button v-if="editing" type="button" class="btn btn-text btn-sm text-warning mr-auto" @click="revoke(editing)"><Ban class="size-4" :stroke-width="1.5" /> {{ $t('Revoke') }}</button>
          <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ editing ? $t('Save key') : $t('Generate key') }}</button>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
