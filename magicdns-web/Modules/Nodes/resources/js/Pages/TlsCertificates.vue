<script setup lang="ts">
import { Head, router, useForm } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { LockKeyhole, Plus, RefreshCw, Trash2, Upload } from 'lucide-vue-next';
import { ref } from 'vue';
import FormField from '@/Components/FormField.vue';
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
}

defineProps<{ certificates: CertificateRow[]; clusters: { id: string; name: string }[]; acmeDirectory: string }>();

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
const readFile = (event: Event, field: 'cert_pem' | 'key_pem') => {
    const file = (event.target as HTMLInputElement).files?.[0];
    if (file) file.text().then((text) => (custom[field] = text));
};
</script>

<template>
  <Head :title="$t('TLS Certificates')" />
  <AppLayout :title="$t('TLS Certificates')">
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
              <td colspan="6" class="text-base-content/60 whitespace-normal py-8 text-center">{{ $t('No TLS certificates yet: nodes with source = "control-plane" serve no DoT/DoH/DoQ.') }}</td>
            </tr>
          </tbody>
        </table>
      </div>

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
  </AppLayout>
</template>
