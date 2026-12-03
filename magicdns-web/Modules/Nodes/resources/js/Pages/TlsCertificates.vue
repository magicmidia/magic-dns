<script setup lang="ts">
import { Head, Link, router, useForm } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { LockKeyhole, Plus, RefreshCw, Trash2, Upload } from 'lucide-vue-next';
import { onMounted, ref, watch } from 'vue';
import FormField from '@/Components/FormField.vue';
import NodeScopeSelect from '@/Components/NodeScopeSelect.vue';
import SettingsTabs from '@/Components/SettingsTabs.vue';
import { fetchNodeSection, fromLines, nodeSection, toLines } from '@/composables/nodeConfig';
import AppLayout from '@/Layouts/AppLayout.vue';

interface CertificateRow {
    id: string;
    name: string;
    domains: string[];
    source: 'acme' | 'custom';
    cluster: string | null;
    not_after: string | null;
    status: 'pending' | 'issuing' | 'valid' | 'failed';
    last_error: string | null;
    /** C36: transports served with this certificate. */
    usage: string[];
}

const props = defineProps<{
    certificates: CertificateRow[];
    clusters: { id: string; name: string }[];
    acmeDirectory: string;
    acme: { directory_url: string; contact_email: string | null; renew_days: number };
    usages: string[];
}>();

const options = { preserveScroll: true };
const mode = ref<'acme' | 'custom'>('acme');
const acme = useForm({ name: '', domains: '', cluster_id: '' });
const custom = useForm({ name: '', cluster_id: '', cert_pem: '', key_pem: '' });
const statusBadge: Record<CertificateRow['status'], string> = { valid: 'badge-success', failed: 'badge-error', issuing: 'badge-info', pending: '' };
const date = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString() : '—');
const firstError = (errors: Record<string, string | undefined>, field: string) =>
    errors[field] ?? Object.entries(errors).find(([key]) => key.startsWith(`${field}.`))?.[1];

const issue = () =>
    acme
        .transform((d) => ({
            name: d.name,
            cluster_id: d.cluster_id || null,
            domains: d.domains.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean),
        }))
        .post('/security/certificates/acme', { ...options, onSuccess: () => acme.reset() });
const upload = () =>
    custom
        .transform((d) => ({ ...d, cluster_id: d.cluster_id || null }))
        .post('/security/certificates/custom', { ...options, onSuccess: () => custom.reset() });
const renew = (c: CertificateRow) => router.post(`/security/certificates/${c.id}/renew`, {}, options);
const remove = (c: CertificateRow) => {
    if (confirm(trans('Delete certificate :name? Nodes using it fall back to another certificate or stop serving TLS.', { name: c.name }))) {
        router.delete(`/security/certificates/${c.id}`, options);
    }
};
const usageLabels: Record<string, string> = { dot: 'DoT', doh: 'DoH', doq: 'DoQ', xot: 'XoT' };
const toggleUsage = (c: CertificateRow, usage: string) =>
    router.put(
        `/security/certificates/${c.id}/usage`,
        { usage: c.usage.includes(usage) ? c.usage.filter((u) => u !== usage) : [...c.usage, usage] },
        options,
    );
const servedBy = (usage: string) => props.certificates.filter((c) => c.usage.includes(usage)).map((c) => c.name);

const acmeTesting = ref(false);
const acmeError = ref<string | null>(null);
const testAcme = () =>
    router.post('/security/certificates/acme-test', {}, {
        ...options,
        onStart: () => (acmeTesting.value = true),
        onFinish: () => (acmeTesting.value = false),
        onSuccess: () => (acmeError.value = null),
        onError: (errors) => (acmeError.value = errors.directory_url ?? null),
    });

// DoT/DoH/DoQ/XoT/DDR: the `listen` node-config section (C6) at the chosen scope, not in the page props, sent whole.
const listenScope = ref('global');
const scopeBar = ref<InstanceType<typeof NodeScopeSelect> | null>(null);
const listenState = ref<'loading' | 'error' | 'ready'>('loading');
const listenSet = ref(false);
type ListenConfig = {
    dot: string[]; doh: string[]; doq: string[]; doh_path: string; doh_http3: boolean; tls_min_version: string; tcp_idle_secs: number;
    edns_padding: boolean; tls_session_resumption: boolean; doq_zero_rtt: boolean; doh_trusted_proxies: string[]; xot: boolean; xot_mutual_tls: boolean; ddr: boolean;
};
const listen = useForm({ scope: 'global', config: nodeSection<ListenConfig>('listen', null) });
const lists = ref({ dot: '', doh: '', doq: '', doh_trusted_proxies: '' });
const loadListen = async () => {
    listenState.value = 'loading';
    try {
        const config = await fetchNodeSection('listen', listenScope.value);
        listenSet.value = config !== null;
        listen.defaults({ scope: listenScope.value, config: nodeSection<ListenConfig>('listen', config) });
        listen.reset();
        listen.clearErrors();
        lists.value = { dot: toLines(listen.config.dot), doh: toLines(listen.config.doh), doq: toLines(listen.config.doq), doh_trusted_proxies: toLines(listen.config.doh_trusted_proxies) };
        listenState.value = 'ready';
    } catch {
        listenState.value = 'error';
    }
};
onMounted(loadListen);
watch(listenScope, loadListen);
const saveListen = () =>
    listen
        .transform((d) => ({
            ...d,
            config: { ...d.config, dot: fromLines(lists.value.dot), doh: fromLines(lists.value.doh), doq: fromLines(lists.value.doq), doh_trusted_proxies: fromLines(lists.value.doh_trusted_proxies) },
        }))
        .put('/settings/node-config/listen', { ...options, onSuccess: () => ((listenSet.value = true), void scopeBar.value?.refresh()) });
const listenError = (field: string) =>
    Object.entries(listen.errors as Record<string, string | undefined>).find(([key]) => key === `config.${field}` || key.startsWith(`config.${field}.`))?.[1];

const readFile = (event: Event, field: 'cert_pem' | 'key_pem') => {
    const file = (event.target as HTMLInputElement).files?.[0];
    if (file) file.text().then((text) => (custom[field] = text));
};
</script>

<template>
  <Head :title="$t('TLS Certificates')" />
  <AppLayout :title="$t('Settings')">
    <SettingsTabs />
    <div class="grid gap-4 lg:grid-cols-[1fr_24rem]">
      <div class="card border-base-300 overflow-x-auto border">
        <table class="table table-sm">
          <thead>
            <tr>
              <th>{{ $t('Name') }}</th>
              <th>{{ $t('Domains') }}</th>
              <th>{{ $t('Cluster') }}</th>
              <th>{{ $t('Expires') }}</th>
              <th>{{ $t('Status') }}</th>
              <th>{{ $t('Usage') }}</th>
              <th class="w-20" />
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in certificates" :key="c.id">
              <td>
                <p class="font-medium"><LockKeyhole class="text-base-content/50 inline size-4" :stroke-width="1.5" /> {{ c.name }}</p>
                <p class="text-base-content/60 text-xs">{{ c.source === 'acme' ? 'ACME' : $t('Custom') }}</p>
              </td>
              <td class="max-w-xs break-all font-mono text-xs">{{ c.domains.join(', ') }}</td>
              <td class="text-sm">{{ c.cluster ?? $t('All clusters') }}</td>
              <td class="font-mono text-xs">{{ date(c.not_after) }}</td>
              <td>
                <span class="badge badge-soft badge-sm" :class="statusBadge[c.status]">{{ $t(`tls.${c.status}`) }}</span>
                <p v-if="c.last_error" class="text-error mt-1 max-w-xs break-words text-xs">{{ c.last_error }}</p>
              </td>
              <td>
                <div class="flex flex-wrap gap-1" role="group" :aria-label="$t('Usage of :name', { name: c.name })">
                  <button
                    v-for="u in usages"
                    :key="u"
                    type="button"
                    class="btn btn-xs"
                    :class="c.usage.includes(u) ? 'btn-primary' : 'btn-soft'"
                    :aria-pressed="c.usage.includes(u)"
                    @click="toggleUsage(c, u)"
                  >
                    {{ usageLabels[u] ?? u }}
                  </button>
                </div>
              </td>
              <td class="text-right">
                <button v-if="c.source === 'acme'" class="btn btn-text btn-xs btn-square" :aria-label="$t('Renew now')" :disabled="c.status === 'issuing'" @click="renew(c)">
                  <RefreshCw class="size-4" :stroke-width="1.5" />
                </button>
                <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" @click="remove(c)">
                  <Trash2 class="size-4" :stroke-width="1.5" />
                </button>
              </td>
            </tr>
            <tr v-if="!certificates.length">
              <td colspan="7" class="text-base-content/60 whitespace-normal py-8 text-center">{{ $t('No TLS certificates yet: nodes with source = "control-plane" serve no DoT/DoH/DoQ.') }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="space-y-4">
      <section class="card border-base-300 space-y-2 border p-4" aria-labelledby="acme-title">
        <div class="flex items-center gap-2">
          <h2 id="acme-title" class="text-sm font-semibold">ACME</h2>
          <Link href="/settings/acme" class="btn btn-text btn-xs ml-auto">{{ $t('Edit') }}</Link>
        </div>
        <dl class="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
          <dt class="text-base-content/60">{{ $t('Directory') }}</dt>
          <dd class="break-all font-mono">{{ props.acme.directory_url }}</dd>
          <dt class="text-base-content/60">{{ $t('E-mail') }}</dt>
          <dd class="break-all">{{ props.acme.contact_email || '—' }}</dd>
          <dt class="text-base-content/60">{{ $t('Renew before') }}</dt>
          <dd>{{ props.acme.renew_days }} {{ $t('days') }}</dd>
        </dl>
        <button type="button" class="btn btn-soft btn-sm w-full" :disabled="acmeTesting" @click="testAcme">{{ $t('Test directory') }}</button>
        <p v-if="acmeError" class="text-error text-xs" role="alert">{{ acmeError }}</p>
      </section>
      <div class="card border-base-300 h-fit border p-4">
        <nav class="tabs tabs-bordered mb-3" role="tablist" :aria-label="$t('New certificate')">
          <button type="button" role="tab" class="tab" :class="{ 'tab-active border-primary': mode === 'acme' }" :aria-selected="mode === 'acme'" @click="mode = 'acme'">ACME</button>
          <button type="button" role="tab" class="tab" :class="{ 'tab-active border-primary': mode === 'custom' }" :aria-selected="mode === 'custom'" @click="mode = 'custom'">{{ $t('Upload') }}</button>
        </nav>

        <form v-if="mode === 'acme'" class="space-y-3" @submit.prevent="issue">
          <p class="text-base-content/60 text-xs">
            {{ $t('DNS-01 in the native zone containing each domain; the nodes must be its public authoritative servers.') }}
            <span class="block break-all font-mono">{{ acmeDirectory }}</span>
          </p>
          <FormField id="acme-name" :label="$t('Name')" :error="acme.errors.name">
            <input id="acme-name" v-model="acme.name" class="input w-full" required maxlength="120" />
          </FormField>
          <FormField id="acme-domains" :label="$t('Domains (one per line, *.domain allowed)')" :error="firstError(acme.errors, 'domains')">
            <textarea id="acme-domains" v-model="acme.domains" rows="3" class="textarea w-full font-mono text-sm" placeholder="dns.example.com&#10;*.dns.example.com" required />
          </FormField>
          <FormField id="acme-cluster" :label="$t('Cluster')" :error="acme.errors.cluster_id">
            <select id="acme-cluster" v-model="acme.cluster_id" class="select w-full">
              <option value="">{{ $t('All clusters') }}</option>
              <option v-for="cl in clusters" :key="cl.id" :value="cl.id">{{ cl.name }}</option>
            </select>
          </FormField>
          <button type="submit" class="btn btn-primary btn-sm w-full" :disabled="acme.processing"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('Issue certificate') }}</button>
        </form>

        <form v-else class="space-y-3" @submit.prevent="upload">
          <FormField id="custom-name" :label="$t('Name')" :error="custom.errors.name">
            <input id="custom-name" v-model="custom.name" class="input w-full" required maxlength="120" />
          </FormField>
          <FormField id="custom-cluster" :label="$t('Cluster')" :error="custom.errors.cluster_id">
            <select id="custom-cluster" v-model="custom.cluster_id" class="select w-full">
              <option value="">{{ $t('All clusters') }}</option>
              <option v-for="cl in clusters" :key="cl.id" :value="cl.id">{{ cl.name }}</option>
            </select>
          </FormField>
          <FormField id="custom-cert" :label="$t('Certificate chain (PEM, leaf first)')" :error="custom.errors.cert_pem">
            <textarea id="custom-cert" v-model="custom.cert_pem" rows="4" class="textarea w-full font-mono text-xs" required />
            <input type="file" accept=".pem,.crt,.cer" class="file-input file-input-sm mt-1 w-full" :aria-label="$t('Load certificate file')" @change="readFile($event, 'cert_pem')" />
          </FormField>
          <FormField id="custom-key" :label="$t('Private key (PEM)')" :error="custom.errors.key_pem">
            <textarea id="custom-key" v-model="custom.key_pem" rows="4" class="textarea w-full font-mono text-xs" autocomplete="off" required />
            <input type="file" accept=".pem,.key" class="file-input file-input-sm mt-1 w-full" :aria-label="$t('Load key file')" @change="readFile($event, 'key_pem')" />
          </FormField>
          <button type="submit" class="btn btn-primary btn-sm w-full" :disabled="custom.processing"><Upload class="size-4" :stroke-width="1.5" /> {{ $t('Upload') }}</button>
        </form>
      </div>
      </div>
    </div>

    <form class="mt-4" aria-labelledby="transport-title" @submit.prevent="saveListen">
      <div class="mb-2 flex flex-wrap items-center gap-2">
        <h2 id="transport-title" class="text-sm font-semibold">{{ $t('Encrypted transports') }}</h2>
        <span v-if="listenState === 'ready' && !listenSet" class="text-base-content/60 text-xs">
          {{ listenScope === 'global' ? $t('Not set globally: nodes use their local file. Saving applies these values to every magic-dnsd node.') : $t('Not set at this scope: the wider scope (or the local file) applies. Saving overrides it here.') }}
        </span>
        <button v-if="listenState === 'ready'" type="submit" class="btn btn-primary btn-sm ml-auto" :disabled="listen.processing">{{ $t('Save') }}</button>
      </div>
      <NodeScopeSelect ref="scopeBar" v-model="listenScope" :sections="['listen']" :overridden="listenSet" @reset="loadListen" />
      <div v-if="listenState === 'loading'" class="grid gap-4 md:grid-cols-2 xl:grid-cols-4" aria-busy="true">
        <div v-for="i in 4" :key="i" class="card border-base-300 h-48 animate-pulse border" />
      </div>
      <div v-else-if="listenState === 'error'" class="alert alert-soft alert-error flex items-center gap-2" role="alert">
        {{ $t('Could not load the transport configuration.') }}
        <button type="button" class="btn btn-sm ml-auto" @click="loadListen">{{ $t('Try again') }}</button>
      </div>
      <div v-else class="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <section class="card border-base-300 border p-4">
          <h3 class="mb-2 text-sm font-semibold">DNS over TLS (DoT)</h3>
          <div class="space-y-3">
            <FormField id="listen-dot" :label="$t('Listen on (ip:port, one per line; empty = off)')" :error="listenError('dot')">
              <textarea id="listen-dot" v-model="lists.dot" rows="2" class="textarea w-full font-mono text-sm" placeholder="0.0.0.0:853" spellcheck="false" />
            </FormField>
            <FormField id="listen-tls" :label="$t('Minimum TLS version')" :error="listenError('tls_min_version')">
              <select id="listen-tls" v-model="listen.config.tls_min_version" class="select w-full font-mono">
                <option value="1.2">TLS 1.2</option>
                <option value="1.3">TLS 1.3</option>
              </select>
            </FormField>
            <label class="flex cursor-pointer items-center justify-between gap-2 text-sm">{{ $t('Session resumption') }} <input v-model="listen.config.tls_session_resumption" type="checkbox" class="switch switch-primary switch-sm" /></label>
            <label class="flex cursor-pointer items-center justify-between gap-2 text-sm">{{ $t('EDNS padding') }} <input v-model="listen.config.edns_padding" type="checkbox" class="switch switch-primary switch-sm" /></label>
            <p class="text-base-content/60 text-xs">{{ $t('Certificate') }}: {{ servedBy('dot').join(', ') || '—' }}</p>
          </div>
        </section>
        <section class="card border-base-300 border p-4">
          <h3 class="mb-2 text-sm font-semibold">DNS over HTTPS (DoH)</h3>
          <div class="space-y-3">
            <FormField id="listen-doh" :label="$t('Listen on (ip:port, one per line; empty = off)')" :error="listenError('doh')">
              <textarea id="listen-doh" v-model="lists.doh" rows="2" class="textarea w-full font-mono text-sm" placeholder="0.0.0.0:443" spellcheck="false" />
            </FormField>
            <FormField id="listen-doh-path" :label="$t('Path')" :error="listenError('doh_path')">
              <input id="listen-doh-path" v-model="listen.config.doh_path" class="input w-full font-mono" required />
            </FormField>
            <label class="flex cursor-pointer items-center justify-between gap-2 text-sm">HTTP/3 <input v-model="listen.config.doh_http3" type="checkbox" class="switch switch-primary switch-sm" /></label>
            <FormField id="listen-proxies" :label="$t('Trusted proxies (CIDR or acl:<name>)')" :error="listenError('doh_trusted_proxies')">
              <textarea id="listen-proxies" v-model="lists.doh_trusted_proxies" rows="2" class="textarea w-full font-mono text-sm" spellcheck="false" />
            </FormField>
            <p class="text-base-content/60 text-xs">{{ $t('Certificate') }}: {{ servedBy('doh').join(', ') || '—' }}</p>
          </div>
        </section>
        <section class="card border-base-300 border p-4">
          <h3 class="mb-2 text-sm font-semibold">DNS over QUIC (DoQ)</h3>
          <div class="space-y-3">
            <FormField id="listen-doq" :label="$t('Listen on (ip:port, one per line; empty = off)')" :error="listenError('doq')">
              <textarea id="listen-doq" v-model="lists.doq" rows="2" class="textarea w-full font-mono text-sm" placeholder="0.0.0.0:853" spellcheck="false" />
            </FormField>
            <label class="flex cursor-pointer items-center justify-between gap-2 text-sm">{{ $t('0-RTT') }} <input v-model="listen.config.doq_zero_rtt" type="checkbox" class="switch switch-primary switch-sm" /></label>
            <p class="text-base-content/60 text-xs">{{ $t('Certificate') }}: {{ servedBy('doq').join(', ') || '—' }}</p>
          </div>
        </section>
        <section class="card border-base-300 border p-4">
          <h3 class="mb-2 text-sm font-semibold">{{ $t('XoT and DDR') }}</h3>
          <div class="space-y-3">
            <label class="flex cursor-pointer items-center justify-between gap-2 text-sm">{{ $t('Zone transfer over TLS (XoT)') }} <input v-model="listen.config.xot" type="checkbox" class="switch switch-primary switch-sm" /></label>
            <label class="flex cursor-pointer items-center justify-between gap-2 text-sm">{{ $t('Require client certificate (mTLS)') }} <input v-model="listen.config.xot_mutual_tls" type="checkbox" class="switch switch-primary switch-sm" :disabled="!listen.config.xot" /></label>
            <label class="flex cursor-pointer items-center justify-between gap-2 text-sm">{{ $t('Discovery of designated resolvers (DDR)') }} <input v-model="listen.config.ddr" type="checkbox" class="switch switch-primary switch-sm" /></label>
            <FormField id="listen-idle" :label="$t('TCP/TLS idle timeout (seconds)')" :error="listenError('tcp_idle_secs')">
              <input id="listen-idle" v-model.number="listen.config.tcp_idle_secs" type="number" min="0" max="3600" class="input w-full font-mono" required />
            </FormField>
            <p class="text-base-content/60 text-xs">{{ $t('Certificate') }}: {{ servedBy('xot').join(', ') || '—' }}</p>
          </div>
        </section>
      </div>
    </form>
  </AppLayout>
</template>
