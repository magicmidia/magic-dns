<script setup lang="ts">
import { router, useForm } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { BookOpen, Check, Pencil, Plus, RefreshCw, Trash2, TriangleAlert } from 'lucide-vue-next';
import { ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import { blocklistActionLabels, type BlocklistRow, type CatalogEntry } from '../filteringTypes';

defineProps<{ blocklists: BlocklistRow[]; catalog: CatalogEntry[]; formats: string[]; tsigKeys: { id: string; name: string }[]; actions: string[]; canManage: boolean }>();

const formatTime = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '—');
const options = { preserveScroll: true };

const dialog = ref<HTMLDialogElement | null>(null);
const editing = ref<BlocklistRow | null>(null);
const blank = { name: '', source: 'url' as 'url' | 'axfr', source_url: '', format: 'domains', axfr_server: '', axfr_zone: '', axfr_tsig_key_id: '', action: '', enabled: true, refresh_interval_minutes: 720 };
const form = useForm({ ...blank });
const openForm = (row: BlocklistRow | null) => {
    editing.value = row;
    form.defaults(
        row
            ? {
                  name: row.name,
                  source: row.source ?? 'url',
                  source_url: row.source_url ?? '',
                  format: row.format,
                  axfr_server: row.axfr_server ?? '',
                  axfr_zone: row.axfr_zone ?? '',
                  axfr_tsig_key_id: row.axfr_tsig_key_id ?? '',
                  action: row.action ?? '',
                  enabled: row.enabled,
                  refresh_interval_minutes: row.refresh_interval_minutes,
              }
            : { ...blank },
    );
    form.reset();
    form.clearErrors();
    dialog.value?.showModal();
};
// Only the fields of the chosen source are sent; empty optional selects go as null.
const save = () => {
    const done = { ...options, onSuccess: () => dialog.value?.close() };
    form.transform(({ source_url, axfr_server, axfr_zone, axfr_tsig_key_id, action, ...data }) => ({
        ...data,
        action: action || null,
        ...(data.source === 'axfr' ? { axfr_server, axfr_zone, axfr_tsig_key_id: axfr_tsig_key_id || null } : { source_url }),
    }));
    if (editing.value) form.put(`/filtering/blocklists/${editing.value.id}`, done);
    else form.post('/filtering/blocklists', done);
};
const sourceLabel = (row: BlocklistRow) => (row.source === 'axfr' ? `AXFR ${row.axfr_zone ?? ''} @ ${row.axfr_server ?? ''}` : (row.source_url ?? ''));

const toggle = (row: BlocklistRow) => router.put(`/filtering/blocklists/${row.id}/enabled`, { enabled: !row.enabled }, options);
const refresh = (row: BlocklistRow) => router.post(`/filtering/blocklists/${row.id}/refresh`, {}, options);
const remove = (row: BlocklistRow) => {
    if (confirm(trans('Delete blocklist :name? Policies using it lose it.', { name: row.name }))) router.delete(`/filtering/blocklists/${row.id}`, options);
};

const catalogDialog = ref<HTMLDialogElement | null>(null);
const addFromCatalog = (entry: CatalogEntry) => router.post('/filtering/blocklists/catalog', { catalog_key: entry.key }, options);
</script>

<template>
  <div>
    <div v-if="canManage" class="mb-4 flex flex-wrap justify-end gap-2">
      <button class="btn btn-soft btn-sm" @click="catalogDialog?.showModal()">
        <BookOpen class="size-4" :stroke-width="1.5" /> {{ $t('Catalog') }}
      </button>
      <button class="btn btn-primary btn-sm" @click="openForm(null)">
        <Plus class="size-4" :stroke-width="1.5" /> {{ $t('New blocklist') }}
      </button>
    </div>

    <div class="card border-base-300 overflow-x-auto border">
      <table class="table">
        <thead>
          <tr>
            <th>{{ $t('Enabled') }}</th>
            <th>{{ $t('Name') }}</th>
            <th>{{ $t('Format') }}</th>
            <th>{{ $t('Rules') }}</th>
            <th>{{ $t('Last update') }}</th>
            <th class="hidden 2xl:table-cell">SHA-256</th>
            <th>{{ $t('Status') }}</th>
            <th v-if="canManage"><span class="sr-only">{{ $t('Actions') }}</span></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="row in blocklists" :key="row.id" class="hover">
            <td>
              <input
                type="checkbox"
                class="switch switch-primary switch-sm"
                :checked="row.enabled"
                :disabled="!canManage"
                :aria-label="$t('Enable :name', { name: row.name })"
                @change="toggle(row)"
              />
            </td>
            <td class="max-w-56">
              <p class="truncate font-medium">{{ row.name }}</p>
              <p class="text-base-content/60 truncate font-mono text-xs" :title="sourceLabel(row)">{{ sourceLabel(row) }}</p>
            </td>
            <td>
              <span class="badge badge-soft badge-sm">{{ row.format }}</span>
              <span v-if="row.action" class="badge badge-soft badge-info badge-sm ml-1" :title="$t('Action')">{{ $t(blocklistActionLabels[row.action] ?? row.action) }}</span>
            </td>
            <td class="font-mono text-sm">{{ row.rules_count.toLocaleString() }}</td>
            <td class="text-sm">{{ formatTime(row.last_fetched_at) }}</td>
            <td class="hidden font-mono text-xs 2xl:table-cell" :title="row.sha256 ?? ''">{{ row.sha256 ? row.sha256.slice(0, 12) : '—' }}</td>
            <td>
              <span v-if="row.last_error" class="text-error flex items-center gap-1 text-xs" :title="row.last_error">
                <TriangleAlert class="size-4 shrink-0" :stroke-width="1.5" /> <span class="max-w-48 truncate">{{ row.last_error }}</span>
              </span>
              <span v-else-if="row.sha256" class="badge badge-soft badge-success badge-sm">{{ $t('Ready') }}</span>
              <span v-else class="badge badge-soft badge-sm">{{ $t('Not downloaded') }}</span>
            </td>
            <td v-if="canManage" class="whitespace-nowrap text-right">
              <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Refresh now')" :title="$t('Refresh now')" @click="refresh(row)">
                <RefreshCw class="size-4" :stroke-width="1.5" />
              </button>
              <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="openForm(row)">
                <Pencil class="size-4" :stroke-width="1.5" />
              </button>
              <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" @click="remove(row)">
                <Trash2 class="size-4" :stroke-width="1.5" />
              </button>
            </td>
          </tr>
          <tr v-if="!blocklists.length">
            <td :colspan="canManage ? 8 : 7" class="text-base-content/60 py-8 text-center">{{ $t('No blocklists yet. Add one from the catalog.') }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-md rounded-[13px] p-0 backdrop:bg-black/40">
      <form class="space-y-3 p-5" @submit.prevent="save">
        <h2 class="text-lg font-semibold">{{ editing ? $t('Edit blocklist') : $t('New blocklist') }}</h2>
        <FormField id="bl-name" :label="$t('Name')" :error="form.errors.name">
          <input id="bl-name" v-model="form.name" class="input w-full" :class="{ 'is-invalid': form.errors.name }" required maxlength="120" />
        </FormField>
        <fieldset>
          <legend class="label-text mb-1 text-sm">{{ $t('Source') }}</legend>
          <div class="join">
            <label v-for="s in (['url', 'axfr'] as const)" :key="s" class="join-item btn btn-sm has-[:focus-visible]:ring-primary has-[:focus-visible]:ring-2" :class="form.source === s ? 'btn-primary' : 'btn-soft'">
              <input v-model="form.source" type="radio" name="bl-source" :value="s" class="sr-only" />
              {{ s === 'url' ? $t('Download (URL)') : $t('Zone transfer (AXFR)') }}
            </label>
          </div>
          <p v-if="form.errors.source" class="text-error mt-1 text-xs" role="alert">{{ form.errors.source }}</p>
        </fieldset>
        <FormField v-if="form.source === 'url'" id="bl-url" :label="$t('Source URL')" :error="form.errors.source_url">
          <input id="bl-url" v-model="form.source_url" type="url" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.source_url }" placeholder="https://" required maxlength="512" />
        </FormField>
        <template v-else>
          <div class="grid grid-cols-2 gap-3">
            <FormField id="bl-axfr-server" :label="$t('Primary server')" :error="form.errors.axfr_server">
              <input id="bl-axfr-server" v-model="form.axfr_server" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.axfr_server }" placeholder="192.0.2.53:53" required maxlength="255" />
            </FormField>
            <FormField id="bl-axfr-zone" :label="$t('RPZ zone')" :error="form.errors.axfr_zone">
              <input id="bl-axfr-zone" v-model="form.axfr_zone" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.axfr_zone }" placeholder="rpz.example." required maxlength="255" />
            </FormField>
          </div>
          <FormField id="bl-axfr-tsig" :label="$t('TSIG key')" :error="form.errors.axfr_tsig_key_id">
            <select id="bl-axfr-tsig" v-model="form.axfr_tsig_key_id" class="select w-full">
              <option value="">{{ $t('None') }}</option>
              <option v-for="k in tsigKeys" :key="k.id" :value="k.id">{{ k.name }}</option>
            </select>
          </FormField>
        </template>
        <FormField id="bl-action" :label="$t('Action')" :error="form.errors.action">
          <select id="bl-action" v-model="form.action" class="select w-full">
            <option value="">{{ $t("Policy's block mode") }}</option>
            <option v-for="a in actions" :key="a" :value="a">{{ $t(blocklistActionLabels[a] ?? a) }}</option>
          </select>
        </FormField>
        <div class="grid grid-cols-2 gap-3">
          <FormField v-if="form.source === 'url'" id="bl-format" :label="$t('Format')" :error="form.errors.format">
            <select id="bl-format" v-model="form.format" class="select w-full">
              <option v-for="f in formats" :key="f" :value="f">{{ f }}</option>
            </select>
          </FormField>
          <FormField id="bl-interval" :label="$t('Refresh every (minutes)')" :error="form.errors.refresh_interval_minutes">
            <input id="bl-interval" v-model.number="form.refresh_interval_minutes" type="number" min="30" max="10080" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.refresh_interval_minutes }" required />
          </FormField>
        </div>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="form.enabled" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Enabled') }}
        </label>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </dialog>

    <dialog ref="catalogDialog" class="bg-base-100 text-base-content m-auto w-full max-w-lg rounded-[13px] p-0 backdrop:bg-black/40">
      <div class="space-y-3 p-5">
        <h2 class="text-lg font-semibold">{{ $t('Curated catalog') }}</h2>
        <p class="text-base-content/70 text-sm">{{ $t('Lists are added disabled; enable them to download and use in policies.') }}</p>
        <ul class="divide-base-300 divide-y">
          <li v-for="entry in catalog" :key="entry.key" class="flex items-center gap-3 py-2">
            <div class="min-w-0 flex-1">
              <p class="font-medium">{{ entry.name }}</p>
              <p class="text-base-content/60 truncate font-mono text-xs">{{ entry.format }} · {{ entry.source_url }}</p>
            </div>
            <span v-if="entry.added" class="text-success flex items-center gap-1 text-sm"><Check class="size-4" :stroke-width="1.5" /> {{ $t('Added') }}</span>
            <button v-else class="btn btn-soft btn-sm" @click="addFromCatalog(entry)">
              <Plus class="size-4" :stroke-width="1.5" /> {{ $t('Add') }}
            </button>
          </li>
        </ul>
        <div class="flex justify-end pt-2">
          <button type="button" class="btn btn-primary btn-sm" @click="catalogDialog?.close()">{{ $t('Done') }}</button>
        </div>
      </div>
    </dialog>
  </div>
</template>
