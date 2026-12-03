<script setup lang="ts">
import { Head, router, useForm, usePage } from '@inertiajs/vue3';
import { onKeyStroke } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { Pencil, Plus, Send, Trash2, X } from 'lucide-vue-next';
import { computed, reactive, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import type { SharedProps } from '@/types';
import IncidentTabs from '../Components/IncidentTabs.vue';
import { categoryLabels } from '../telemetryTypes';

interface Channel {
    id: string;
    name: string;
    type: string;
    min_severity: string;
    enabled: boolean;
    config: Record<string, string>;
    options: ChannelOptions | null;
    secrets_set: string[];
}
interface ChannelOptions {
    quiet_hours: { start: string; end: string } | null;
    group_by_incident: boolean;
    auto_resolve: boolean;
}
interface AlertRuleRow {
    id: string;
    category: string;
    severity: string;
    enabled: boolean;
    thresholds: Record<string, number>;
}

const props = defineProps<{
    channels: Channel[];
    rules: AlertRuleRow[];
    types: { value: string; keys: string[]; secrets: string[] }[];
    severities: string[];
    retentionDays: number;
}>();

const page = usePage<SharedProps>();
const options = { preserveScroll: true };
const typeLabels: Record<string, string> = { webhook: 'Webhook', slack: 'Slack', discord: 'Discord', telegram: 'Telegram', email: 'E-mail', pagerduty: 'PagerDuty', teams: 'Microsoft Teams' };
const keyLabels: Record<string, string> = {
    url: 'URL',
    secret: 'HMAC secret',
    bot_token: 'Bot token',
    chat_id: 'Chat ID',
    to: 'Recipients (comma-separated)',
    routing_key: 'Integration (routing) key',
};
const placeholders: Record<string, Record<string, string>> = {
    webhook: { url: 'https://hooks.example.com/magicdns' },
    slack: { url: 'https://hooks.slack.com/services/…' },
    discord: { url: 'https://discord.com/api/webhooks/…' },
    telegram: { bot_token: '123456:ABC…', chat_id: '-1001234567890' },
    email: { to: 'noc@example.com, sre@example.com' },
    pagerduty: { routing_key: '32 hex characters' },
    teams: { url: 'https://….webhook.office.com/…' },
};

const drawerOpen = ref(false);
const editing = ref<Channel | null>(null);
const form = useForm({
    name: '',
    type: 'webhook',
    min_severity: 'warn',
    enabled: true,
    config: {} as Record<string, string>,
    // Channel options (M-CFG-NOTIF): quiet hours as a switch + HH:MM pair, sent as null when off.
    quiet: false,
    quiet_start: '22:00',
    quiet_end: '07:00',
    group_by_incident: false,
    auto_resolve: true,
});
const currentType = computed(() => props.types.find((t) => t.value === (editing.value?.type ?? form.type)) ?? props.types[0]);
const openForm = (channel: Channel | null) => {
    editing.value = channel;
    form.defaults({
        name: channel?.name ?? '',
        type: channel?.type ?? 'webhook',
        min_severity: channel?.min_severity ?? 'warn',
        enabled: channel?.enabled ?? true,
        config: { ...(channel?.config ?? {}) },
        quiet: !!channel?.options?.quiet_hours,
        quiet_start: channel?.options?.quiet_hours?.start ?? '22:00',
        quiet_end: channel?.options?.quiet_hours?.end ?? '07:00',
        group_by_incident: channel?.options?.group_by_incident ?? false,
        auto_resolve: channel?.options?.auto_resolve ?? true,
    });
    form.reset();
    form.clearErrors();
    drawerOpen.value = true;
};
onKeyStroke('Escape', () => (drawerOpen.value = false));
const save = () => {
    const done = { ...options, onSuccess: () => (drawerOpen.value = false) };
    const payload = ({ quiet, quiet_start, quiet_end, group_by_incident, auto_resolve, ...rest }: typeof form.data extends () => infer D ? D : never) => ({
        ...rest,
        options: { quiet_hours: quiet ? { start: quiet_start, end: quiet_end } : null, group_by_incident, auto_resolve },
    });
    if (editing.value)
        form.transform((d) => {
            const { type: _type, ...rest } = payload(d);
            return rest;
        }).put(`/alerting/channels/${editing.value.id}`, done);
    else form.transform(payload).post('/alerting/channels', done);
};
const configError = (key: string) => (form.errors as Record<string, string | undefined>)[`config.${key}`];
const remove = (channel: Channel) => {
    if (confirm(trans('Delete channel :name?', { name: channel.name }))) router.delete(`/alerting/channels/${channel.id}`, options);
};
const test = (channel: Channel) => router.post(`/alerting/channels/${channel.id}/test`, {}, options);
const testError = computed(() => page.props.errors.test);

const ruleForms = reactive(
    Object.fromEntries(props.rules.map((r) => [r.id, { severity: r.severity, enabled: r.enabled, thresholds: { ...r.thresholds } }])),
);
const thresholdLabels: Record<string, string> = {
    seconds: 'Seconds without heartbeat',
    lag_seconds: 'Lag (s)',
    min_nxdomain: 'Min. NXDOMAIN',
    min_ratio: 'Min. NXDOMAIN ratio (0–1)',
    min_queries: 'Min. queries',
    window_minutes: 'Window (min)',
    resolve_after_minutes: 'Auto-resolve after (min quiet)',
    escalate_after_minutes: 'Escalate after (min without ACK)',
};
const saveRule = (rule: AlertRuleRow) => router.put(`/alerting/rules/${rule.id}`, ruleForms[rule.id], options);

const retention = useForm({ retention_days: props.retentionDays });
const saveRetention = () => retention.put('/alerting/retention', options);
</script>

<template>
  <Head :title="$t('Alerting')" />
  <AppLayout :title="$t('Incident Center')">
    <IncidentTabs current="alerting" :alerting="true" />

    <div class="space-y-6">
      <section class="card border-base-300 border p-4">
        <div class="mb-3 flex flex-wrap items-center gap-2">
          <div>
            <h2 class="text-sm font-semibold">{{ $t('Notification channels') }}</h2>
            <p class="text-base-content/60 text-xs">{{ $t('Each channel receives incidents at or above its minimum severity, when they open, escalate and resolve.') }}</p>
          </div>
          <button class="btn btn-primary btn-sm ml-auto" @click="openForm(null)"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('New channel') }}</button>
        </div>
        <p v-if="testError" class="alert alert-soft alert-error mb-3 text-sm" role="alert">{{ testError }}</p>
        <ul class="divide-base-300 divide-y">
          <li v-for="channel in channels" :key="channel.id" class="flex flex-wrap items-center gap-2 py-2" :class="{ 'opacity-60': !channel.enabled }">
            <span class="badge badge-soft badge-sm">{{ typeLabels[channel.type] ?? channel.type }}</span>
            <span class="min-w-0 flex-1 truncate text-sm font-medium">{{ channel.name }}</span>
            <span class="text-base-content/60 font-mono text-xs uppercase">≥ {{ channel.min_severity }}</span>
            <span v-if="!channel.enabled" class="badge badge-soft badge-sm">{{ $t('Disabled') }}</span>
            <button class="btn btn-text btn-xs" @click="test(channel)"><Send class="size-3.5" :stroke-width="1.5" /> {{ $t('Send test') }}</button>
            <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="openForm(channel)"><Pencil class="size-4" :stroke-width="1.5" /></button>
            <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" @click="remove(channel)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
          </li>
          <li v-if="!channels.length" class="text-base-content/60 py-4 text-center text-sm">{{ $t('No channels yet: incidents only show here.') }}</li>
        </ul>
      </section>

      <section class="card border-base-300 border p-4">
        <h2 class="text-sm font-semibold">{{ $t('Detectors') }}</h2>
        <p class="text-base-content/60 mb-3 text-xs">{{ $t('Checked every minute. Open incidents without ACK escalate one severity level after the configured time.') }}</p>
        <div class="grid gap-3 md:grid-cols-2">
          <form v-for="rule in rules" :key="rule.id" class="border-base-300 space-y-2 rounded-lg border p-3" @submit.prevent="saveRule(rule)">
            <div class="flex items-center gap-2">
              <input v-model="ruleForms[rule.id].enabled" type="checkbox" class="switch switch-primary switch-sm" :aria-label="$t('Enabled')" />
              <h3 class="flex-1 text-sm font-medium">{{ $t(categoryLabels[rule.category] ?? rule.category) }}</h3>
              <select v-model="ruleForms[rule.id].severity" class="select select-sm w-24 font-mono uppercase" :aria-label="$t('Severity')">
                <option v-for="sev in severities" :key="sev" :value="sev">{{ sev }}</option>
              </select>
            </div>
            <div class="grid grid-cols-2 gap-2">
              <label v-for="(_, key) in rule.thresholds" :key="key" class="text-base-content/70 text-xs">
                {{ $t(thresholdLabels[key] ?? key) }}
                <input v-model.number="ruleForms[rule.id].thresholds[key]" type="number" min="0" :step="key === 'min_ratio' ? 0.05 : 1" class="input input-sm mt-0.5 w-full font-mono" required />
              </label>
            </div>
            <p v-if="page.props.errors['thresholds.min_ratio'] && 'min_ratio' in rule.thresholds" class="text-error text-xs" role="alert">{{ page.props.errors['thresholds.min_ratio'] }}</p>
            <div class="flex justify-end"><button class="btn btn-outline btn-xs">{{ $t('Save') }}</button></div>
          </form>
        </div>
      </section>

      <section class="card border-base-300 border p-4">
        <h2 class="text-sm font-semibold">{{ $t('Query log retention') }}</h2>
        <form class="mt-2 flex flex-wrap items-end gap-2" @submit.prevent="saveRetention">
          <FormField id="retention" :label="$t('Days kept (daily partitions)')" :error="retention.errors.retention_days">
            <input id="retention" v-model.number="retention.retention_days" type="number" min="1" max="365" class="input input-sm w-32 font-mono" required />
          </FormField>
          <button class="btn btn-outline btn-sm" :disabled="retention.processing">{{ $t('Save') }}</button>
        </form>
      </section>
    </div>

    <div v-if="drawerOpen" class="fixed inset-0 z-40 bg-black/30" @click="drawerOpen = false" />
    <aside
      v-if="drawerOpen"
      class="bg-base-100 border-base-300 fixed inset-y-0 right-0 z-50 w-full max-w-md overflow-y-auto border-l p-5 shadow-xl"
      role="dialog"
      :aria-label="editing ? $t('Edit channel') : $t('New channel')"
    >
      <form class="space-y-4" @submit.prevent="save">
        <div class="flex items-center gap-2">
          <h2 class="text-lg font-semibold">{{ editing ? $t('Edit channel') : $t('New channel') }}</h2>
          <button type="button" class="btn btn-text btn-sm btn-square ml-auto" :aria-label="$t('Close')" @click="drawerOpen = false"><X class="size-4" :stroke-width="1.5" /></button>
        </div>
        <FormField id="ch-name" :label="$t('Name')" :error="form.errors.name">
          <input id="ch-name" v-model="form.name" class="input w-full" maxlength="120" required />
        </FormField>
        <FormField id="ch-type" :label="$t('Type')" :error="form.errors.type">
          <select id="ch-type" v-model="form.type" class="select w-full" :disabled="!!editing">
            <option v-for="t in types" :key="t.value" :value="t.value">{{ typeLabels[t.value] ?? t.value }}</option>
          </select>
        </FormField>
        <FormField v-for="key in currentType.keys" :id="`ch-${key}`" :key="key" :label="$t(keyLabels[key] ?? key)" :error="configError(key)">
          <input
            :id="`ch-${key}`"
            v-model="form.config[key]"
            class="input w-full font-mono text-sm"
            :type="currentType.secrets.includes(key) ? 'password' : 'text'"
            :placeholder="editing?.secrets_set.includes(key) ? $t('Set — leave empty to keep') : placeholders[form.type]?.[key] ?? ''"
            :required="!editing?.secrets_set.includes(key)"
            autocomplete="off"
          />
        </FormField>
        <FormField id="ch-sev" :label="$t('Minimum severity')" :error="form.errors.min_severity">
          <select id="ch-sev" v-model="form.min_severity" class="select w-full font-mono uppercase">
            <option v-for="sev in severities" :key="sev" :value="sev">{{ sev }}</option>
          </select>
        </FormField>
        <fieldset class="border-base-300 space-y-2 rounded-lg border p-3">
          <legend class="px-1 text-sm font-medium">{{ $t('Delivery options') }}</legend>
          <label class="flex items-center gap-2 text-sm"><input v-model="form.quiet" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Quiet hours (only critical incidents)') }}</label>
          <div v-if="form.quiet" class="grid grid-cols-2 gap-2">
            <FormField id="ch-quiet-start" :label="$t('From')" :error="(form.errors as Record<string, string>)['options.quiet_hours']">
              <input id="ch-quiet-start" v-model="form.quiet_start" type="time" class="input input-sm w-full font-mono" required />
            </FormField>
            <FormField id="ch-quiet-end" :label="$t('To')">
              <input id="ch-quiet-end" v-model="form.quiet_end" type="time" class="input input-sm w-full font-mono" required />
            </FormField>
          </div>
          <label class="flex items-center gap-2 text-sm"><input v-model="form.group_by_incident" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Group by incident (no escalation messages)') }}</label>
          <label class="flex items-center gap-2 text-sm"><input v-model="form.auto_resolve" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Notify when the incident resolves') }}</label>
        </fieldset>
        <label class="flex items-center gap-2 text-sm"><input v-model="form.enabled" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Enabled') }}</label>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="drawerOpen = false">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </aside>
  </AppLayout>
</template>
