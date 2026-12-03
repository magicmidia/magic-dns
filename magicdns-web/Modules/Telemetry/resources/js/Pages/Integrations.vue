<script setup lang="ts">
import { Head, Link, router, useForm } from '@inertiajs/vue3';
import { useClipboard } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { Check, Copy, PlugZap, RefreshCw, Trash2, X } from 'lucide-vue-next';
import { computed, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import IntegrationsTabs from '@/Components/IntegrationsTabs.vue';
import InternalDestinationsSwitch from '../Components/InternalDestinationsSwitch.vue';
import { fromLines, toLines } from '@/composables/nodeConfig';
import { useAuth } from '@/composables/useAuth';
import AppLayout from '@/Layouts/AppLayout.vue';
import { relativeTime } from '../telemetryTypes';

interface Integration {
    type: string;
    connected: boolean;
    enabled: boolean;
    config: Record<string, unknown> | null;
    secrets_set: string[];
    last_sync_at: string | null;
    last_error: string | null;
    pending_deletions: { zone_id: string; zone: string | null; requested_at: string }[];
}

const props = defineProps<{
    integrations: Integration[];
    channels: Record<string, { count: number; enabled: number }>;
    syslog: { enabled: boolean; destination: string | null; format: string; streams: string[] };
    projects: { terraform: string; ansible: string };
    metricsUrl: string;
    allowInternalDestinations: boolean;
}>();

const { can } = useAuth();
type Kind = 'url' | 'text' | 'secret' | 'lines' | 'bool' | 'streams';
interface FieldSpec { key: string; label: string; kind: Kind; placeholder?: string; help?: string; required?: boolean }

/** Card text and the fields of each type (IntegrationTypes::rules on the backend). */
const META: Record<string, { name: string; category: string; description: string; fields: FieldSpec[] }> = {
    zabbix: {
        name: 'Zabbix', category: 'Monitoring', description: 'Hosts and items for each node, fed by the heartbeat metrics.',
        fields: [
            { key: 'url', label: 'URL', kind: 'url', placeholder: 'https://zabbix.example.com', required: true },
            { key: 'token', label: 'API token', kind: 'secret' },
            { key: 'host_group', label: 'Host group', kind: 'text', placeholder: 'MagicDNS' },
        ],
    },
    grafana: {
        name: 'Grafana', category: 'Monitoring', description: 'Dashboards over the Prometheus metrics and annotations for zone changes.',
        fields: [
            { key: 'url', label: 'URL', kind: 'url', placeholder: 'https://grafana.example.com', required: true },
            { key: 'token', label: 'Service account token', kind: 'secret' },
            { key: 'folder', label: 'Folder', kind: 'text', placeholder: 'MagicDNS' },
            { key: 'prometheus_url', label: 'Prometheus URL for the data source (optional)', kind: 'url', placeholder: 'https://prometheus.example.com' },
            { key: 'annotations', label: 'Annotate zone changes', kind: 'bool' },
        ],
    },
    prometheus: {
        name: 'Prometheus', category: 'Monitoring', description: 'Scrape endpoint with QPS, latency, cache and replication of every node.',
        fields: [
            { key: 'networks', label: 'Networks allowed to scrape (one CIDR per line)', kind: 'lines', placeholder: '10.0.0.0/8' },
            { key: 'labels', label: 'Extra labels (key=value, one per line)', kind: 'lines', placeholder: 'env=prod' },
        ],
    },
    terraform: {
        name: 'Terraform', category: 'Automation', description: 'Provider for zones, records and policies as code, through API v1.',
        fields: [{ key: 'block_zone_deletion', label: 'Block zone deletion (ask here first)', kind: 'bool' }],
    },
    ansible: {
        name: 'Ansible', category: 'Automation', description: 'magicdns.dns collection: zones, records and policies in playbooks.',
        fields: [{ key: 'block_zone_deletion', label: 'Block zone deletion (ask here first)', kind: 'bool' }],
    },
    elasticsearch: {
        name: 'Elasticsearch', category: 'Logs & SIEM', description: 'Indexes query logs, audit and panel access for search and retention.',
        fields: [
            { key: 'url', label: 'URL', kind: 'url', placeholder: 'https://es.example.com:9200', required: true },
            { key: 'api_key', label: 'API key', kind: 'secret' },
            { key: 'index', label: 'Index', kind: 'text', placeholder: 'magicdns', required: true },
            { key: 'streams', label: 'What to send', kind: 'streams' },
        ],
    },
};
const STREAMS = ['queries', 'audit', 'access'];
const streamLabels: Record<string, string> = { queries: 'DNS queries', audit: 'Audit', access: 'Panel access' };

/** Cards backed by other screens: notification channels (Alerting) and the log export (Settings › Logs). */
const channelCards = [
    { type: 'slack', name: 'Slack' },
    { type: 'teams', name: 'Microsoft Teams' },
    { type: 'telegram', name: 'Telegram' },
    { type: 'pagerduty', name: 'PagerDuty' },
];
const LOG_SETTINGS_URL = '/settings/logs';

const initials = (name: string) => name.replace(/^Microsoft /, '').slice(0, 2);
const status = (i: Integration) =>
    !i.connected ? { label: 'Not connected', dot: 'bg-base-content/30', badge: 'badge-soft' }
    : i.last_error ? { label: 'Error', dot: 'bg-error', badge: 'badge-soft badge-error' }
    : !i.enabled ? { label: 'Disabled', dot: 'bg-warning', badge: 'badge-soft badge-warning' }
    : { label: 'Connected', dot: 'bg-success', badge: 'badge-soft badge-success' };

// ---- Connect / edit ----
const dialog = ref<HTMLDialogElement | null>(null);
const editing = ref<Integration | null>(null);
const meta = computed(() => (editing.value ? META[editing.value.type] : null));
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- fields differ per integration type
const form = useForm<Record<string, any>>({});
const open = (integration: Integration) => {
    editing.value = integration;
    const config = integration.config ?? {};
    const values: Record<string, unknown> = { enabled: integration.connected ? integration.enabled : true };
    for (const f of META[integration.type].fields) {
        const v = config[f.key];
        values[f.key] = f.kind === 'lines' ? toLines(v) : f.kind === 'bool' ? (v ?? f.key === 'block_zone_deletion') : f.kind === 'streams' ? (Array.isArray(v) ? [...v] : []) : f.kind === 'secret' ? '' : (v ?? '');
    }
    form.defaults(values);
    form.reset();
    form.clearErrors();
    dialog.value?.showModal();
};

const secret = ref<{ type: string; token: string; snippet: string } | null>(null);
const save = () => {
    const integration = editing.value!;
    form
        .transform((data) => {
            const out: Record<string, unknown> = { ...data };
            for (const f of META[integration.type].fields) if (f.kind === 'lines') out[f.key] = fromLines(String(data[f.key] ?? ''));
            return out;
        })
        .put(`/integrations/${integration.type}`, {
            preserveScroll: true,
            onSuccess: () => dialog.value?.close(),
            onFlash: (flash) => (secret.value = (flash.integration as typeof secret.value | undefined) ?? null),
        });
};
const fieldError = (key: string) => {
    const errors = form.errors as Record<string, string | undefined>;
    return errors[key] ?? Object.entries(errors).find(([k]) => k.startsWith(`${key}.`))?.[1];
};

const options = { preserveScroll: true };
const testing = ref<string | null>(null);
const test = (i: Integration) => router.post(`/integrations/${i.type}/test`, {}, { ...options, onStart: () => (testing.value = i.type), onFinish: () => (testing.value = null) });
/** Zabbix (hosts, items) and Grafana (data source, dashboard) push their objects on demand. */
const SYNCABLE = ['zabbix', 'grafana'];
const sync = (i: Integration) => router.post(`/integrations/${i.type}/sync`, {}, { ...options, onStart: () => (testing.value = i.type), onFinish: () => (testing.value = null) });
const disconnect = (i: Integration) => {
    const warning = ['terraform', 'ansible'].includes(i.type) ? 'Disconnect :name? Its API token is deleted and the automation stops working.' : 'Disconnect :name?';
    if (confirm(trans(warning, { name: META[i.type].name }))) router.delete(`/integrations/${i.type}`, options);
};
const decide = (i: Integration, zoneId: string, zone: string | null, confirmed: boolean) => {
    if (confirmed && !confirm(trans('Delete zone :zone? This cannot be undone.', { zone: zone ?? zoneId }))) return;
    router.post(`/integrations/${i.type}/deletions/${zoneId}`, { confirm: confirmed }, options);
};

const { copy, copied } = useClipboard();
</script>

<template>
  <Head :title="$t('Integrations')" />
  <AppLayout :title="$t('Integrations & APIs')">
    <IntegrationsTabs current="/integrations" />
    <InternalDestinationsSwitch :allowed="allowInternalDestinations" />

    <div v-if="secret" class="alert alert-soft alert-warning mb-4 flex-col items-stretch gap-2" role="alert">
      <div class="flex items-start gap-2">
        <p class="flex-1 text-sm font-medium">{{ $t(':name token: copy it now, it will not be shown again.', { name: META[secret.type]?.name ?? secret.type }) }}</p>
        <button type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('Close')" @click="secret = null"><X class="size-4" :stroke-width="1.5" /></button>
      </div>
      <pre class="bg-base-100 overflow-x-auto rounded-lg p-3 font-mono text-xs">{{ secret.snippet }}</pre>
      <div class="flex flex-wrap gap-2">
        <button type="button" class="btn btn-soft btn-sm" @click="copy(secret.snippet)"><Copy class="size-4" :stroke-width="1.5" /> {{ $t('Copy configuration') }}</button>
        <button type="button" class="btn btn-soft btn-sm" @click="copy(secret.token)"><Copy class="size-4" :stroke-width="1.5" /> {{ $t('Copy token') }}</button>
        <span v-if="copied" class="text-success self-center text-xs" role="status">{{ $t('Copied.') }}</span>
      </div>
    </div>

    <div class="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
      <section v-for="i in integrations" :key="i.type" class="card border-base-300 border" :aria-labelledby="`int-${i.type}`">
        <div class="card-body gap-3">
          <div class="flex items-start gap-3">
            <span class="bg-primary/10 text-primary flex size-10 shrink-0 items-center justify-center rounded-[10px] text-sm font-semibold" aria-hidden="true">{{ initials(META[i.type]?.name ?? i.type) }}</span>
            <div class="min-w-0 flex-1">
              <h2 :id="`int-${i.type}`" class="truncate font-semibold">{{ META[i.type]?.name ?? i.type }}</h2>
              <p class="text-base-content/60 text-xs">{{ $t(META[i.type]?.category ?? '') }}</p>
            </div>
            <span class="badge badge-sm gap-1.5" :class="status(i).badge"><span class="size-1.5 rounded-full" :class="status(i).dot" aria-hidden="true" />{{ $t(status(i).label) }}</span>
          </div>
          <p class="text-base-content/80 flex-1 text-sm">{{ $t(META[i.type]?.description ?? '') }}</p>
          <p v-if="i.last_error" class="text-error text-xs" role="alert">{{ i.last_error }}</p>
          <p v-if="i.type === 'prometheus' && i.connected" class="text-base-content/60 truncate font-mono text-xs">{{ metricsUrl }}</p>
          <p v-if="(i.type === 'terraform' || i.type === 'ansible')" class="text-base-content/60 text-xs">{{ $t('Project in the repository:') }} <span class="font-mono">{{ projects[i.type] }}</span></p>

          <div v-if="i.pending_deletions.length" class="border-warning/40 bg-warning/5 rounded-lg border p-2">
            <p class="mb-1 text-xs font-medium">{{ $t('Zone deletions waiting for confirmation') }}</p>
            <ul class="divide-base-300 divide-y">
              <li v-for="d in i.pending_deletions" :key="d.zone_id" class="flex flex-wrap items-center gap-2 py-1 text-xs">
                <span class="min-w-0 flex-1 truncate font-mono">{{ d.zone ?? d.zone_id }}</span>
                <span class="text-base-content/60">{{ relativeTime(d.requested_at) }}</span>
                <button type="button" class="btn btn-error btn-soft btn-xs" @click="decide(i, d.zone_id, d.zone, true)">{{ $t('Delete zone') }}</button>
                <button type="button" class="btn btn-text btn-xs" @click="decide(i, d.zone_id, d.zone, false)">{{ $t('Keep') }}</button>
              </li>
            </ul>
          </div>

          <div class="border-base-300 flex flex-wrap items-center gap-2 border-t pt-3">
            <span class="text-base-content/60 min-w-0 flex-1 truncate text-xs">
              {{ i.last_sync_at ? $t('Last check :time', { time: relativeTime(i.last_sync_at) }) : i.connected ? $t('Never checked') : '' }}
            </span>
            <template v-if="i.connected">
              <button type="button" class="btn btn-text btn-xs" :disabled="testing === i.type" @click="test(i)"><PlugZap class="size-3.5" :stroke-width="1.5" /> {{ $t('Test') }}</button>
              <button v-if="SYNCABLE.includes(i.type) && i.enabled" type="button" class="btn btn-text btn-xs" :disabled="testing === i.type" @click="sync(i)"><RefreshCw class="size-3.5" :stroke-width="1.5" /> {{ $t('Sync now') }}</button>
              <button type="button" class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Disconnect')" :title="$t('Disconnect')" @click="disconnect(i)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
            </template>
            <button type="button" class="btn btn-sm" :class="i.connected ? 'btn-soft' : 'btn-primary'" @click="open(i)">{{ i.connected ? $t('Edit') : $t('Connect') }}</button>
          </div>
        </div>
      </section>

      <section v-for="c in channelCards" :key="c.type" class="card border-base-300 border" :aria-labelledby="`int-${c.type}`">
        <div class="card-body gap-3">
          <div class="flex items-start gap-3">
            <span class="bg-primary/10 text-primary flex size-10 shrink-0 items-center justify-center rounded-[10px] text-sm font-semibold" aria-hidden="true">{{ initials(c.name) }}</span>
            <div class="min-w-0 flex-1">
              <h2 :id="`int-${c.type}`" class="truncate font-semibold">{{ c.name }}</h2>
              <p class="text-base-content/60 text-xs">{{ $t('Alerts') }}</p>
            </div>
            <span v-if="channels[c.type]?.enabled" class="badge badge-soft badge-success badge-sm gap-1.5"><span class="bg-success size-1.5 rounded-full" aria-hidden="true" />{{ $t('Connected') }}</span>
            <span v-else class="badge badge-soft badge-sm gap-1.5"><span class="bg-base-content/30 size-1.5 rounded-full" aria-hidden="true" />{{ $t('Not connected') }}</span>
          </div>
          <p class="text-base-content/80 flex-1 text-sm">{{ $t('Incident notifications, configured as a channel in Alerting.') }}</p>
          <div class="border-base-300 flex flex-wrap items-center gap-2 border-t pt-3">
            <span class="text-base-content/60 flex-1 text-xs">
              {{ channels[c.type] ? $t(':count channels · :enabled enabled', { count: String(channels[c.type].count), enabled: String(channels[c.type].enabled) }) : $t('No channels') }}
            </span>
            <Link v-if="can('notifications.manage')" href="/alerting" class="btn btn-soft btn-sm">{{ $t('Manage in Alerting') }}</Link>
          </div>
        </div>
      </section>

      <section class="card border-base-300 border" aria-labelledby="int-syslog">
        <div class="card-body gap-3">
          <div class="flex items-start gap-3">
            <span class="bg-primary/10 text-primary flex size-10 shrink-0 items-center justify-center rounded-[10px] text-sm font-semibold" aria-hidden="true">Sy</span>
            <div class="min-w-0 flex-1">
              <h2 id="int-syslog" class="truncate font-semibold">Syslog / SIEM</h2>
              <p class="text-base-content/60 text-xs">{{ $t('Logs & SIEM') }}</p>
            </div>
            <span v-if="syslog.enabled" class="badge badge-soft badge-success badge-sm gap-1.5"><Check class="size-3" :stroke-width="1.5" />{{ $t('Connected') }}</span>
            <span v-else class="badge badge-soft badge-sm">{{ $t('Not connected') }}</span>
          </div>
          <p class="text-base-content/80 flex-1 text-sm">{{ $t('Log export (syslog over TLS, HTTP JSON or file) set in Settings › Logs & retention.') }}</p>
          <div class="border-base-300 flex flex-wrap items-center gap-2 border-t pt-3">
            <span class="text-base-content/60 min-w-0 flex-1 truncate font-mono text-xs">{{ syslog.enabled ? `${syslog.destination ?? '—'} · ${syslog.format}` : '' }}</span>
            <Link :href="LOG_SETTINGS_URL" class="btn btn-soft btn-sm">{{ $t('Configure') }}</Link>
          </div>
        </div>
      </section>
    </div>

    <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-lg rounded-[13px] p-0 backdrop:bg-black/40" aria-labelledby="int-form-title">
      <form v-if="editing && meta" class="space-y-3 p-5" @submit.prevent="save">
        <div class="flex items-center gap-2">
          <h2 id="int-form-title" class="text-lg font-semibold">{{ editing.connected ? $t('Edit :name', { name: meta.name }) : $t('Connect :name', { name: meta.name }) }}</h2>
          <button type="button" class="btn btn-text btn-sm btn-square ml-auto" :aria-label="$t('Close')" @click="dialog?.close()"><X class="size-4" :stroke-width="1.5" /></button>
        </div>
        <template v-for="f in meta.fields" :key="f.key">
          <label v-if="f.kind === 'bool'" class="flex cursor-pointer items-center gap-3 text-sm">
            <input v-model="form[f.key]" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t(f.label) }}
          </label>
          <fieldset v-else-if="f.kind === 'streams'">
            <legend class="label-text mb-1 text-sm">{{ $t(f.label) }}</legend>
            <label v-for="s in STREAMS" :key="s" class="mr-4 inline-flex items-center gap-2 text-sm">
              <input v-model="form[f.key]" type="checkbox" :value="s" class="checkbox checkbox-sm" /> {{ $t(streamLabels[s]) }}
            </label>
            <p v-if="fieldError(f.key)" class="text-error mt-1 text-xs" role="alert">{{ fieldError(f.key) }}</p>
          </fieldset>
          <FormField v-else :id="`int-${f.key}`" :label="$t(f.label)" :error="fieldError(f.key)">
            <textarea v-if="f.kind === 'lines'" :id="`int-${f.key}`" v-model="form[f.key]" rows="3" class="textarea w-full font-mono text-sm" :placeholder="f.placeholder" spellcheck="false" />
            <input
              v-else
              :id="`int-${f.key}`"
              v-model="form[f.key]"
              class="input w-full"
              :class="{ 'font-mono text-sm': f.kind !== 'text' }"
              :type="f.kind === 'secret' ? 'password' : f.kind === 'url' ? 'url' : 'text'"
              :placeholder="f.kind === 'secret' && editing.secrets_set.includes(f.key) ? $t('Set — leave empty to keep') : f.placeholder"
              :required="f.required"
              autocomplete="off"
            />
          </FormField>
        </template>
        <p v-if="editing.type === 'prometheus'" class="text-base-content/60 text-xs">{{ $t('A scrape token is generated on the first save and shown once with the scrape configuration.') }}</p>
        <p v-if="(editing.type === 'terraform' || editing.type === 'ansible') && !editing.connected" class="text-base-content/60 text-xs">
          {{ $t('Connecting creates a scoped API token (zones, records, filtering), shown once with the configuration snippet.') }}
        </p>
        <label class="flex cursor-pointer items-center gap-3 text-sm">
          <input v-model="form.enabled" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Enabled') }}
        </label>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ editing.connected ? $t('Save') : $t('Connect') }}</button>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
