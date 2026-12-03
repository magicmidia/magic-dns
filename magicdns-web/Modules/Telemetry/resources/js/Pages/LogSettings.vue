<script setup lang="ts">
import { Head, Link, useForm, usePage } from '@inertiajs/vue3';
import { Save, Send, ShieldCheck, SlidersHorizontal } from 'lucide-vue-next';
import FormField from '@/Components/FormField.vue';
import SettingsTabs from '@/Components/SettingsTabs.vue';
import AppLayout from '@/Layouts/AppLayout.vue';

const props = defineProps<{
    settings: {
        query_retention_days: number;
        audit_retention_days: number;
        audit_hash_chain: boolean;
        log_sensitive_reads: boolean;
        system_retention_days: number;
        export_enabled: boolean;
        export_destination: string;
        export_address: string;
        export_format: string;
        export_streams: string[];
    };
    /** Last exported position per stream. */
    exportCursors: Record<string, string>;
    destinations: string[];
    formats: string[];
    streams: string[];
    /** Level, sampling and IP anonymization of the nodes' query log (node configuration, C6). */
    nodeLoggingUrl: string;
}>();

// The route prefix belongs to the settings tab: post relative to the page URL.
const base = usePage().url.split(/[?#]/)[0].replace(/\/$/, '');
const options = { preserveScroll: true };
const destinationLabels: Record<string, string> = { syslog_tls: 'Syslog over TLS', http_json: 'HTTP (JSON)', file: 'File on the server' };
const formatLabels: Record<string, string> = { json: 'JSON', cef: 'CEF', rfc5424: 'Syslog (RFC 5424)' };
const streamLabels: Record<string, string> = { queries: 'DNS queries', audit: 'Audit', access: 'Panel access' };
const placeholders: Record<string, string> = { syslog_tls: 'tls://siem.example:6514', http_json: 'https://siem.example/ingest', file: '/var/log/magicdns/export.log' };

const { audit_hash_chain: _chain, ...editable } = props.settings;
const form = useForm({ ...editable, export_streams: [...props.settings.export_streams] });
const save = () => form.put(base, options);

// "Send test event" uses the values on screen, saved or not.
const test = useForm({ export_destination: '', export_format: '', export_address: '' });
const sendTest = () => {
    Object.assign(test, { export_destination: form.export_destination, export_format: form.export_format, export_address: form.export_address });
    test.post(`${base}/export/test`, options);
};
const nodeLoggingPath = new URL(props.nodeLoggingUrl, window.location.origin).pathname;
</script>

<template>
  <Head :title="$t('Logs & retention')" />
  <AppLayout :title="$t('Settings')">
    <SettingsTabs />

    <form class="grid gap-4 xl:grid-cols-2" @submit.prevent="save">
      <section class="card border-base-300 border" aria-labelledby="ret-q-title">
        <div class="card-body gap-3">
          <div>
            <h2 id="ret-q-title" class="font-semibold">{{ $t('DNS queries') }}</h2>
            <p class="text-base-content/60 text-sm">{{ $t('Query log kept by the Control Plane.') }}</p>
          </div>
          <FormField id="ret-queries" :label="$t('Retention (days)')" :error="form.errors.query_retention_days">
            <input id="ret-queries" v-model.number="form.query_retention_days" type="number" min="1" max="90" class="input w-full font-mono" required />
          </FormField>
          <Link :href="nodeLoggingPath" class="btn btn-soft btn-sm self-start">
            <SlidersHorizontal class="size-4" :stroke-width="1.5" /> {{ $t('Level, sampling and IP anonymization on the nodes') }}
          </Link>
          <p class="text-base-content/60 text-xs">{{ $t('dnstap output is configured in each node\'s magic-dnsd.toml.') }}</p>
        </div>
      </section>

      <section class="card border-base-300 border" aria-labelledby="ret-a-title">
        <div class="card-body gap-3">
          <div class="flex flex-wrap items-start gap-2">
            <div class="flex-1">
              <h2 id="ret-a-title" class="font-semibold">{{ $t('Audit') }}</h2>
              <p class="text-base-content/60 text-sm">{{ $t('Who changed what in the panel.') }}</p>
            </div>
            <span class="badge badge-soft gap-1" :class="settings.audit_hash_chain ? 'badge-success' : 'badge-warning'">
              <ShieldCheck class="size-3.5" :stroke-width="1.5" /> {{ settings.audit_hash_chain ? $t('Immutable trail (hash chain)') : $t('Hash chain off') }}
            </span>
          </div>
          <FormField id="ret-audit" :label="$t('Retention (days)')" :error="form.errors.audit_retention_days">
            <input id="ret-audit" v-model.number="form.audit_retention_days" type="number" min="30" max="3650" class="input w-full font-mono" required />
          </FormField>
          <label class="flex cursor-pointer items-start gap-3 text-sm">
            <input v-model="form.log_sensitive_reads" type="checkbox" class="switch switch-primary switch-sm mt-0.5" />
            <span>{{ $t('Log reads of sensitive data') }} <span class="text-base-content/60 block text-xs">{{ $t('TSIG secrets, DNSSEC keys and backups downloaded.') }}</span></span>
          </label>
          <div class="flex flex-wrap items-center gap-3">
            <Link href="/audit/verify" method="post" as="button" preserve-scroll class="btn btn-soft btn-sm"><ShieldCheck class="size-4" :stroke-width="1.5" /> {{ $t('Verify now') }}</Link>
            <Link href="/audit" class="link link-hover text-sm">{{ $t('Open the audit log (chain check)') }}</Link>
          </div>
        </div>
      </section>

      <section class="card border-base-300 border" aria-labelledby="ret-s-title">
        <div class="card-body gap-3">
          <div>
            <h2 id="ret-s-title" class="font-semibold">{{ $t('System') }}</h2>
            <p class="text-base-content/60 text-sm">{{ $t('Logs of the application, queues, scheduler, gateway and nodes.') }}</p>
          </div>
          <FormField id="ret-system" :label="$t('Retention (days)')" :error="form.errors.system_retention_days">
            <input id="ret-system" v-model.number="form.system_retention_days" type="number" min="1" max="365" class="input w-full font-mono" required />
          </FormField>
          <Link href="/system-logs" class="link link-hover text-sm">{{ $t('Open the system logs') }}</Link>
        </div>
      </section>

      <section class="card border-base-300 border" aria-labelledby="ret-e-title">
        <div class="card-body gap-3">
          <div>
            <h2 id="ret-e-title" class="font-semibold">{{ $t('Export (SIEM)') }}</h2>
            <p class="text-base-content/60 text-sm">{{ $t('Sends the chosen logs to an external collector as they arrive.') }}</p>
          </div>
          <label class="flex cursor-pointer items-center gap-3 text-sm">
            <input v-model="form.export_enabled" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Export logs') }}
          </label>
          <div class="grid gap-3 sm:grid-cols-2">
            <FormField id="exp-dest" :label="$t('Destination')" :error="form.errors.export_destination">
              <select id="exp-dest" v-model="form.export_destination" class="select w-full">
                <option v-for="d in destinations" :key="d" :value="d">{{ $t(destinationLabels[d] ?? d) }}</option>
              </select>
            </FormField>
            <FormField id="exp-format" :label="$t('Format')" :error="form.errors.export_format">
              <select id="exp-format" v-model="form.export_format" class="select w-full">
                <option v-for="f in formats" :key="f" :value="f">{{ $t(formatLabels[f] ?? f) }}</option>
              </select>
            </FormField>
          </div>
          <FormField id="exp-address" :label="$t('Address')" :error="form.errors.export_address ?? test.errors.export_address">
            <input id="exp-address" v-model="form.export_address" class="input w-full font-mono" maxlength="500" :placeholder="placeholders[form.export_destination] ?? ''" spellcheck="false" />
          </FormField>
          <fieldset>
            <legend class="label-text mb-1 text-sm">{{ $t('What to send') }}</legend>
            <div class="flex flex-wrap gap-4">
              <label v-for="s in streams" :key="s" class="flex cursor-pointer items-center gap-2 text-sm">
                <input v-model="form.export_streams" type="checkbox" class="checkbox checkbox-sm" :value="s" /> {{ $t(streamLabels[s] ?? s) }}
              </label>
            </div>
            <p v-if="form.errors.export_streams" class="text-error mt-1 text-xs" role="alert">{{ form.errors.export_streams }}</p>
          </fieldset>
          <dl v-if="Object.keys(exportCursors).length" class="text-base-content/60 grid grid-cols-[auto_1fr] gap-x-3 text-xs">
            <template v-for="(position, stream) in exportCursors" :key="stream">
              <dt>{{ $t(streamLabels[stream] ?? stream) }}</dt><dd class="truncate font-mono">{{ position }}</dd>
            </template>
          </dl>
          <div class="flex flex-wrap justify-end gap-2">
            <button type="button" class="btn btn-soft btn-sm" :disabled="test.processing || !form.export_address" @click="sendTest"><Send class="size-4" :stroke-width="1.5" /> {{ $t('Send test event') }}</button>
          </div>
        </div>
      </section>

      <div class="flex justify-end xl:col-span-2">
        <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing || !form.isDirty"><Save class="size-4" :stroke-width="1.5" /> {{ $t('Save') }}</button>
      </div>
    </form>
  </AppLayout>
</template>
