<script setup lang="ts">
import { Head, router, useForm } from '@inertiajs/vue3';
import { useClipboard } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { Copy, KeyRound, Plus, Trash2 } from 'lucide-vue-next';
import { ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import AppLayout from '@/Layouts/AppLayout.vue';

interface TsigKeyRow {
    id: string;
    name: string;
    algorithm: string;
    zones: string[];
    created_at: string | null;
}

defineProps<{ keys: TsigKeyRow[]; algorithms: string[] }>();

const options = { preserveScroll: true };
const form = useForm({ name: '', algorithm: 'hmac-sha256', secret: '' });
const created = ref<{ name: string; algorithm: string; secret: string } | null>(null);
const { copy, copied } = useClipboard();

const create = () =>
    form
        .transform((d) => ({ ...d, secret: d.secret || null }))
        .post('/security/tsig-keys', {
            ...options,
            onFlash: (flash) => (created.value = (flash.tsigSecret as typeof created.value | undefined) ?? null),
            onSuccess: () => form.reset(),
        });
const remove = (key: TsigKeyRow) => {
    if (confirm(trans('Delete TSIG key :name?', { name: key.name }))) router.delete(`/security/tsig-keys/${key.id}`, { ...options, onError: (errors) => errors.key && alert(errors.key) });
};
</script>

<template>
  <Head :title="$t('TSIG Keys')" />
  <AppLayout :title="$t('TSIG Keys')">
    <div class="grid gap-4 lg:grid-cols-[1fr_22rem]">
      <div class="card border-base-300 overflow-x-auto border">
        <table class="table table-sm">
          <thead>
            <tr>
              <th>{{ $t('Name') }}</th>
              <th>{{ $t('Algorithm') }}</th>
              <th>{{ $t('Zones') }}</th>
              <th class="w-12" />
            </tr>
          </thead>
          <tbody>
            <tr v-for="key in keys" :key="key.id">
              <td class="font-mono"><KeyRound class="text-base-content/50 inline size-4" :stroke-width="1.5" /> {{ key.name }}</td>
              <td class="font-mono text-xs">{{ key.algorithm }}</td>
              <td class="font-mono text-xs">{{ key.zones.join(', ') || '—' }}</td>
              <td class="text-right">
                <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" :disabled="key.zones.length > 0" @click="remove(key)">
                  <Trash2 class="size-4" :stroke-width="1.5" />
                </button>
              </td>
            </tr>
            <tr v-if="!keys.length">
              <td colspan="4" class="text-base-content/60 py-8 text-center">{{ $t('No TSIG keys yet.') }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <form class="card border-base-300 h-fit space-y-3 border p-4" @submit.prevent="create">
        <h2 class="text-sm font-semibold">{{ $t('New TSIG key') }}</h2>
        <FormField id="tsig-name" :label="$t('Name (domain name)')" :error="form.errors.name">
          <input id="tsig-name" v-model="form.name" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.name }" placeholder="transfer.example.com" required maxlength="253" />
        </FormField>
        <FormField id="tsig-alg" :label="$t('Algorithm')" :error="form.errors.algorithm">
          <select id="tsig-alg" v-model="form.algorithm" class="select w-full font-mono">
            <option v-for="a in algorithms" :key="a" :value="a">{{ a }}</option>
          </select>
        </FormField>
        <FormField id="tsig-secret" :label="$t('Secret (base64, empty = generate)')" :error="form.errors.secret">
          <input id="tsig-secret" v-model="form.secret" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.secret }" autocomplete="off" />
        </FormField>
        <button type="submit" class="btn btn-primary btn-sm w-full" :disabled="form.processing"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('Create') }}</button>

        <div v-if="created" class="bg-base-200 space-y-2 rounded-lg p-3" role="status">
          <p class="text-sm">{{ $t('Copy the secret now. It is shown only once.') }}</p>
          <p class="font-mono text-xs">{{ created.name }} · {{ created.algorithm }}</p>
          <div class="flex items-center gap-2">
            <code class="min-w-0 flex-1 break-all font-mono text-sm">{{ created.secret }}</code>
            <button type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Copy')" @click="copy(created.secret)">
              <Copy class="size-4" :stroke-width="1.5" />
            </button>
          </div>
          <p v-if="copied" class="text-success text-xs">{{ $t('Copied.') }}</p>
        </div>
      </form>
    </div>
  </AppLayout>
</template>
