<script setup lang="ts">
import { Head, router, useForm } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { Pencil, Plus, Send, Trash2, X } from 'lucide-vue-next';
import { ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import IntegrationsTabs from '@/Components/IntegrationsTabs.vue';
import InternalDestinationsSwitch from '../Components/InternalDestinationsSwitch.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import { relativeTime } from '../telemetryTypes';

interface Webhook {
    id: string;
    url: string;
    format: string;
    retries: number;
    timeout: number;
    events: string[];
    active: boolean;
    last_status: number | null;
    secret_set: boolean;
    last_delivery_at: string | null;
}

defineProps<{ webhooks: Webhook[]; events: string[]; formats: string[]; allowInternalDestinations: boolean }>();

const eventLabels: Record<string, string> = {
    zone_changed: 'Zone changed',
    record_changed: 'Record changed',
    replication_failed: 'Replication failed',
    node_down: 'Node down',
    expiring: 'Expiring (keys, certificates, tokens)',
    suspicious_login: 'Suspicious login',
};
const formatLabels: Record<string, string> = { json: 'JSON', chat: 'Chat message (Slack/Teams compatible)' };
const options = { preserveScroll: true };

const dialog = ref<HTMLDialogElement | null>(null);
const editing = ref<Webhook | null>(null);
const blank = () => ({ url: '', format: 'json', secret: '', retries: 3, timeout: 10, events: [] as string[], active: true });
const form = useForm(blank());
const open = (webhook: Webhook | null) => {
    editing.value = webhook;
    form.defaults(webhook ? { ...blank(), ...webhook, secret: '', events: [...webhook.events] } : blank());
    form.reset();
    form.clearErrors();
    dialog.value?.showModal();
};
const save = () => {
    const done = { ...options, onSuccess: () => dialog.value?.close() };
    form.transform((d) => ({ ...d, secret: d.secret || null }));
    if (editing.value) form.put(`/integrations/webhooks/${editing.value.id}`, done);
    else form.post('/integrations/webhooks', done);
};
const remove = (webhook: Webhook) => {
    if (confirm(trans('Delete the webhook to :url?', { url: webhook.url }))) router.delete(`/integrations/webhooks/${webhook.id}`, { ...options, onSuccess: () => dialog.value?.close() });
};
const testing = ref<string | null>(null);
const test = (webhook: Webhook) =>
    router.post(`/integrations/webhooks/${webhook.id}/test`, {}, { ...options, onStart: () => (testing.value = webhook.id), onFinish: () => (testing.value = null) });
const statusClass = (status: number) => (status >= 200 && status < 300 ? 'badge-success' : 'badge-error');
</script>

<template>
  <Head :title="$t('Webhooks')" />
  <AppLayout :title="$t('Integrations & APIs')">
    <IntegrationsTabs current="/integrations/webhooks" />
    <InternalDestinationsSwitch :allowed="allowInternalDestinations" />

    <section class="card border-base-300 border" aria-labelledby="webhooks-title">
      <div class="flex flex-wrap items-start gap-2 p-4 pb-3">
        <div class="min-w-0 flex-1">
          <h2 id="webhooks-title" class="font-semibold">{{ $t('Webhooks') }}</h2>
          <p class="text-base-content/60 text-sm">{{ $t('Events sent by HTTP POST, signed with HMAC-SHA256 when a secret is set.') }}</p>
        </div>
        <button type="button" class="btn btn-primary btn-sm" @click="open(null)"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('New webhook') }}</button>
      </div>
      <div class="overflow-x-auto">
        <table class="table-sm table">
          <thead>
            <tr>
              <th>URL</th><th>{{ $t('Format') }}</th><th>{{ $t('Events') }}</th><th>{{ $t('Retries / timeout') }}</th>
              <th>{{ $t('Last delivery') }}</th><th>{{ $t('Status') }}</th><th><span class="sr-only">{{ $t('Actions') }}</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="w in webhooks" :key="w.id" :class="{ 'opacity-60': !w.active }">
              <td class="max-w-72 truncate font-mono text-xs" :title="w.url">{{ w.url }}</td>
              <td class="whitespace-nowrap text-xs">{{ w.format === 'json' ? 'JSON' : $t('Chat') }}<span v-if="w.secret_set" class="badge badge-soft badge-xs ml-1">HMAC</span></td>
              <td class="max-w-64 truncate text-xs" :title="w.events.map((e) => $t(eventLabels[e] ?? e)).join(', ')">{{ w.events.map((e) => $t(eventLabels[e] ?? e)).join(', ') }}</td>
              <td class="text-base-content/70 whitespace-nowrap font-mono text-xs">{{ w.retries }} · {{ w.timeout }} s</td>
              <td class="whitespace-nowrap text-xs">
                <template v-if="w.last_delivery_at">
                  <span class="badge badge-soft badge-xs mr-1 font-mono" :class="statusClass(w.last_status ?? 0)">{{ w.last_status ? w.last_status : $t('failed') }}</span>
                  <span class="text-base-content/70">{{ relativeTime(w.last_delivery_at) }}</span>
                </template>
                <span v-else class="text-base-content/60">{{ $t('Never') }}</span>
              </td>
              <td>
                <span v-if="w.active" class="badge badge-soft badge-success badge-sm">{{ $t('Active') }}</span>
                <span v-else class="badge badge-soft badge-sm">{{ $t('Paused') }}</span>
              </td>
              <td class="whitespace-nowrap text-right">
                <button type="button" class="btn btn-text btn-xs" :disabled="testing === w.id" @click="test(w)"><Send class="size-3.5" :stroke-width="1.5" /> {{ $t('Send test') }}</button>
                <button type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="open(w)"><Pencil class="size-4" :stroke-width="1.5" /></button>
                <button type="button" class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" @click="remove(w)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
              </td>
            </tr>
            <tr v-if="!webhooks.length">
              <td colspan="7" class="text-base-content/60 py-8 text-center">{{ $t('No webhooks yet.') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-xl rounded-[13px] p-0 backdrop:bg-black/40" aria-labelledby="webhook-form-title">
      <form class="space-y-3 p-5" @submit.prevent="save">
        <div class="flex items-center gap-2">
          <h2 id="webhook-form-title" class="text-lg font-semibold">{{ editing ? $t('Edit webhook') : $t('New webhook') }}</h2>
          <button type="button" class="btn btn-text btn-sm btn-square ml-auto" :aria-label="$t('Close')" @click="dialog?.close()"><X class="size-4" :stroke-width="1.5" /></button>
        </div>
        <FormField id="wh-url" label="URL" :error="form.errors.url">
          <input id="wh-url" v-model="form.url" type="url" class="input w-full font-mono text-sm" maxlength="500" placeholder="https://hooks.example.com/magicdns" required />
        </FormField>
        <div class="grid gap-3 sm:grid-cols-2">
          <FormField id="wh-format" :label="$t('Format')" :error="form.errors.format">
            <select id="wh-format" v-model="form.format" class="select w-full">
              <option v-for="f in formats" :key="f" :value="f">{{ $t(formatLabels[f] ?? f) }}</option>
            </select>
          </FormField>
          <FormField id="wh-secret" :label="$t('Signing secret')" :error="form.errors.secret">
            <input
              id="wh-secret"
              v-model="form.secret"
              type="password"
              class="input w-full font-mono text-sm"
              minlength="16"
              maxlength="255"
              :placeholder="editing?.secret_set ? $t('Set — leave empty to keep') : $t('At least 16 characters (optional)')"
              autocomplete="off"
            />
          </FormField>
          <FormField id="wh-retries" :label="$t('Retries')" :error="form.errors.retries">
            <input id="wh-retries" v-model.number="form.retries" type="number" min="0" max="10" class="input w-full font-mono" required />
          </FormField>
          <FormField id="wh-timeout" :label="$t('Timeout (s)')" :error="form.errors.timeout">
            <input id="wh-timeout" v-model.number="form.timeout" type="number" min="1" max="30" class="input w-full font-mono" required />
          </FormField>
        </div>
        <fieldset>
          <legend class="label-text mb-1 text-sm">{{ $t('Events') }}</legend>
          <div class="grid gap-1 sm:grid-cols-2">
            <label v-for="e in events" :key="e" class="flex cursor-pointer items-center gap-2 text-sm">
              <input v-model="form.events" type="checkbox" :value="e" class="checkbox checkbox-sm" /> {{ $t(eventLabels[e] ?? e) }}
            </label>
          </div>
          <p v-if="form.errors.events" class="text-error mt-1 text-xs" role="alert">{{ form.errors.events }}</p>
        </fieldset>
        <label class="flex cursor-pointer items-center gap-3 text-sm">
          <input v-model="form.active" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Active') }}
        </label>
        <div class="flex flex-wrap justify-end gap-2 pt-2">
          <button v-if="editing" type="button" class="btn btn-text btn-sm text-error mr-auto" @click="remove(editing)"><Trash2 class="size-4" :stroke-width="1.5" /> {{ $t('Delete') }}</button>
          <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing || !form.events.length">{{ $t('Save') }}</button>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
