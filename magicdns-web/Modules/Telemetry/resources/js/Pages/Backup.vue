<script setup lang="ts">
import { Head, router, useForm, usePage, usePoll } from '@inertiajs/vue3';
import { ArchiveRestore, Download, Lock, Play, Save } from 'lucide-vue-next';
import { computed, ref, watch } from 'vue';
import FormField from '@/Components/FormField.vue';
import SettingsTabs from '@/Components/SettingsTabs.vue';
import AppLayout from '@/Layouts/AppLayout.vue';

interface BackupRun {
    id: string;
    kind: 'backup' | 'restore';
    trigger: 'schedule' | 'manual' | 'cli';
    status: 'running' | 'ok' | 'failed';
    destination: string;
    file: string | null;
    size_bytes: number | null;
    contents: { zones?: number; records?: number; keys?: boolean; bind?: boolean } | null;
    encrypted: boolean;
    error: string | null;
    started_at: string;
    finished_at: string | null;
    downloadable: boolean;
}

const props = defineProps<{
    settings: {
        enabled: boolean;
        frequency: string;
        retention_days: number;
        destination: string;
        path: string;
        s3: Partial<Record<'bucket' | 'region' | 'endpoint' | 'key', string>> | [];
        sftp: Partial<Record<'host' | 'port' | 'username', string>> | [];
        encrypt: boolean;
        include_keys: boolean;
        export_bind: boolean;
        has_password: boolean;
        has_destination_secret: boolean;
    };
    runs: BackupRun[];
    running: boolean;
    frequencies: string[];
    destinations: string[];
}>();

// The route prefix belongs to the settings tab: post relative to the page URL.
const base = usePage().url.split(/[?#]/)[0].replace(/\/$/, '');
const options = { preserveScroll: true };
const frequencyLabels: Record<string, string> = { daily: 'Daily (03:00)', every_6_hours: 'Every 6 hours', weekly: 'Weekly (Sunday 03:00)' };
const destinationLabels: Record<string, string> = { local: 'Local disk', s3: 'S3-compatible storage', sftp: 'SFTP server' };

const form = useForm({
    enabled: props.settings.enabled,
    frequency: props.settings.frequency,
    retention_days: props.settings.retention_days,
    destination: props.settings.destination,
    path: props.settings.path,
    s3: { bucket: '', region: '', endpoint: '', key: '', ...props.settings.s3 },
    sftp: { host: '', port: '', username: '', ...props.settings.sftp },
    destination_secret: '',
    encrypt: props.settings.encrypt,
    password: '',
    include_keys: props.settings.include_keys,
    export_bind: props.settings.export_bind,
});
const save = () =>
    form.put(base, {
        ...options,
        onSuccess: () => {
            form.reset('password', 'destination_secret');
            form.defaults();
        },
    });
const runNow = () => router.post(`${base}/run`, {}, options);

// While a backup or restore runs, follow it.
const poll = usePoll(5000, { only: ['runs', 'running'] }, { autoStart: false });
watch(() => props.running, (on) => (on ? poll.start() : poll.stop()), { immediate: true });

// Restore: confirmed with the user's own password; the panel goes into maintenance until it ends.
const dialog = ref<HTMLDialogElement | null>(null);
const target = ref<BackupRun | null>(null);
const restore = useForm({ password: '' });
const askRestore = (run: BackupRun) => {
    target.value = run;
    restore.reset();
    restore.clearErrors();
    dialog.value?.showModal();
};
const confirmRestore = () => target.value && restore.post(`${base}/runs/${target.value.id}/restore`, { ...options, onSuccess: () => dialog.value?.close(), onFinish: () => restore.reset() });

const statusBadge: Record<string, string> = { running: 'badge-info', ok: 'badge-success', failed: 'badge-error' };
const formatSize = (bytes: number | null) =>
    bytes === null ? '—' : bytes < 1024 ? `${bytes} B` : bytes < 1048576 ? `${(bytes / 1024).toFixed(1)} KB` : bytes < 1073741824 ? `${(bytes / 1048576).toFixed(1)} MB` : `${(bytes / 1073741824).toFixed(2)} GB`;
const formatTime = (iso: string) => new Date(iso).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' });
const secretLabel = computed(() => (form.destination === 's3' ? 'Secret access key' : 'Password or private key (PEM)'));
</script>

<template>
  <Head :title="$t('Backup')" />
  <AppLayout :title="$t('Settings')">
    <SettingsTabs />

    <div class="grid gap-4 xl:grid-cols-2">
      <form class="card border-base-300 border" aria-labelledby="bkp-title" @submit.prevent="save">
        <div class="card-body gap-3">
          <div class="flex flex-wrap items-start gap-2">
            <div class="flex-1">
              <h2 id="bkp-title" class="font-semibold">{{ $t('Backup schedule') }}</h2>
              <p class="text-base-content/60 text-sm">{{ $t('Database, settings and zones of this instance.') }}</p>
            </div>
            <button type="button" class="btn btn-soft btn-sm" :disabled="running" @click="runNow">
              <Play class="size-4" :stroke-width="1.5" /> {{ running ? $t('Running…') : $t('Back up now') }}
            </button>
          </div>
          <label class="flex cursor-pointer items-center gap-3 text-sm">
            <input v-model="form.enabled" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Automatic backups') }}
          </label>
          <div class="grid gap-3 sm:grid-cols-2">
            <FormField id="bkp-frequency" :label="$t('Frequency')" :error="form.errors.frequency">
              <select id="bkp-frequency" v-model="form.frequency" class="select w-full" :disabled="!form.enabled">
                <option v-for="f in frequencies" :key="f" :value="f">{{ $t(frequencyLabels[f] ?? f) }}</option>
              </select>
            </FormField>
            <FormField id="bkp-retention" :label="$t('Keep for (days)')" :error="form.errors.retention_days">
              <input id="bkp-retention" v-model.number="form.retention_days" type="number" min="1" max="3650" class="input w-full font-mono" required />
            </FormField>
          </div>

          <h3 class="mt-2 text-sm font-semibold">{{ $t('Destination') }}</h3>
          <div class="grid gap-3 sm:grid-cols-2">
            <FormField id="bkp-destination" :label="$t('Where')" :error="form.errors.destination">
              <select id="bkp-destination" v-model="form.destination" class="select w-full">
                <option v-for="d in destinations" :key="d" :value="d">{{ $t(destinationLabels[d] ?? d) }}</option>
              </select>
            </FormField>
            <FormField id="bkp-path" :label="$t('Folder')" :error="form.errors.path">
              <input id="bkp-path" v-model="form.path" class="input w-full font-mono" maxlength="255" placeholder="magicdns/" spellcheck="false" />
            </FormField>
          </div>
          <div v-if="form.destination === 's3'" class="grid gap-3 sm:grid-cols-2">
            <FormField id="bkp-s3-bucket" :label="$t('Bucket')" :error="form.errors['s3.bucket']">
              <input id="bkp-s3-bucket" v-model="form.s3.bucket" class="input w-full font-mono" required />
            </FormField>
            <FormField id="bkp-s3-region" :label="$t('Region')" :error="form.errors['s3.region']">
              <input id="bkp-s3-region" v-model="form.s3.region" class="input w-full font-mono" placeholder="us-east-1" />
            </FormField>
            <FormField id="bkp-s3-endpoint" :label="$t('Endpoint (optional)')" :error="form.errors['s3.endpoint']">
              <input id="bkp-s3-endpoint" v-model="form.s3.endpoint" type="url" class="input w-full font-mono" placeholder="https://" />
            </FormField>
            <FormField id="bkp-s3-key" :label="$t('Access key')" :error="form.errors['s3.key']">
              <input id="bkp-s3-key" v-model="form.s3.key" class="input w-full font-mono" autocomplete="off" required />
            </FormField>
          </div>
          <div v-if="form.destination === 'sftp'" class="grid gap-3 sm:grid-cols-[1fr_6rem_1fr]">
            <FormField id="bkp-sftp-host" :label="$t('Host')" :error="form.errors['sftp.host']">
              <input id="bkp-sftp-host" v-model="form.sftp.host" class="input w-full font-mono" required />
            </FormField>
            <FormField id="bkp-sftp-port" :label="$t('Port')" :error="form.errors['sftp.port']">
              <input id="bkp-sftp-port" v-model="form.sftp.port" type="number" min="1" max="65535" class="input w-full font-mono" placeholder="22" />
            </FormField>
            <FormField id="bkp-sftp-user" :label="$t('Username')" :error="form.errors['sftp.username']">
              <input id="bkp-sftp-user" v-model="form.sftp.username" class="input w-full font-mono" autocomplete="off" required />
            </FormField>
          </div>
          <FormField v-if="form.destination !== 'local'" id="bkp-secret" :label="$t(secretLabel)" :error="form.errors.destination_secret">
            <textarea
              v-if="form.destination === 'sftp'"
              id="bkp-secret"
              v-model="form.destination_secret"
              rows="2"
              class="textarea w-full font-mono text-xs"
              autocomplete="off"
              spellcheck="false"
              :placeholder="settings.has_destination_secret ? $t('Stored — leave blank to keep it') : ''"
            />
            <input
              v-else
              id="bkp-secret"
              v-model="form.destination_secret"
              type="password"
              class="input w-full font-mono"
              autocomplete="new-password"
              :placeholder="settings.has_destination_secret ? $t('Stored — leave blank to keep it') : ''"
            />
          </FormField>

          <h3 class="mt-2 text-sm font-semibold">{{ $t('Contents') }}</h3>
          <label class="flex cursor-pointer items-center gap-3 text-sm">
            <input v-model="form.encrypt" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Encrypt the archive (AES-256)') }}
          </label>
          <FormField v-if="form.encrypt" id="bkp-password" :label="$t('Archive password')" :error="form.errors.password">
            <input
              id="bkp-password"
              v-model="form.password"
              type="password"
              minlength="12"
              class="input w-full"
              autocomplete="new-password"
              :placeholder="settings.has_password ? $t('Stored — leave blank to keep it') : $t('At least 12 characters')"
            />
            <p class="text-base-content/60 mt-1 text-xs">{{ $t('Never sent to the destination. Without it the archive cannot be restored.') }}</p>
          </FormField>
          <label class="flex cursor-pointer items-start gap-3 text-sm">
            <input v-model="form.include_keys" type="checkbox" class="switch switch-primary switch-sm mt-0.5" />
            <span>{{ $t('Include DNSSEC and TSIG keys') }} <span class="text-base-content/60 block text-xs">{{ $t('Without them, DNSSEC zones are re-keyed after a restore.') }}</span></span>
          </label>
          <label class="flex cursor-pointer items-start gap-3 text-sm">
            <input v-model="form.export_bind" type="checkbox" class="switch switch-primary switch-sm mt-0.5" />
            <span>{{ $t('Export BIND zone files') }} <span class="text-base-content/60 block text-xs">{{ $t('One file per zone, readable outside MagicDNS.') }}</span></span>
          </label>
          <div class="flex justify-end">
            <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing || !form.isDirty"><Save class="size-4" :stroke-width="1.5" /> {{ $t('Save') }}</button>
          </div>
        </div>
      </form>

      <section class="card border-base-300 border" aria-labelledby="runs-title">
        <div class="card-body gap-3">
          <div>
            <h2 id="runs-title" class="font-semibold">{{ $t('Latest backups') }}</h2>
            <p class="text-base-content/60 text-sm">{{ $t('Restoring puts the panel in maintenance until it ends; DNS queries keep being answered.') }}</p>
          </div>
          <div v-if="runs.length" class="overflow-x-auto">
            <table class="table-sm table">
              <thead>
                <tr>
                  <th>{{ $t('Date') }}</th><th>{{ $t('Type') }}</th><th>{{ $t('Status') }}</th><th class="text-right">{{ $t('Size') }}</th><th><span class="sr-only">{{ $t('Actions') }}</span></th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="run in runs" :key="run.id">
                  <td class="whitespace-nowrap">
                    <span class="font-mono text-xs">{{ formatTime(run.started_at) }}</span>
                    <span class="text-base-content/60 block text-xs">{{ $t(`backup.trigger.${run.trigger}`) }} · {{ $t(destinationLabels[run.destination] ?? run.destination) }}</span>
                  </td>
                  <td>
                    <span class="flex items-center gap-1">
                      {{ $t(run.kind === 'backup' ? 'Backup' : 'Restore') }}
                      <Lock v-if="run.encrypted" class="text-base-content/60 size-3.5" :stroke-width="1.5" :aria-label="$t('Encrypted')" />
                    </span>
                    <span v-if="run.contents" class="text-base-content/60 block text-xs">
                      {{ $t(':zones zones · :records records', { zones: String(run.contents.zones ?? 0), records: String(run.contents.records ?? 0) }) }}
                      <template v-if="run.contents.keys"> · {{ $t('keys') }}</template>
                      <template v-if="run.contents.bind"> · BIND</template>
                    </span>
                  </td>
                  <td>
                    <span class="badge badge-soft badge-sm" :class="statusBadge[run.status]">{{ $t(`backup.status.${run.status}`) }}</span>
                    <span v-if="run.error" class="text-error block max-w-56 truncate text-xs" :title="run.error">{{ run.error }}</span>
                  </td>
                  <td class="text-right font-mono text-xs">{{ formatSize(run.size_bytes) }}</td>
                  <td class="whitespace-nowrap text-right">
                    <a v-if="run.downloadable" :href="`${base}/runs/${run.id}/download`" class="btn btn-text btn-xs btn-square" :aria-label="$t('Download :file', { file: run.file ?? '' })" download>
                      <Download class="size-3.5" :stroke-width="1.5" />
                    </a>
                    <button v-if="run.kind === 'backup' && run.status === 'ok'" type="button" class="btn btn-text btn-xs" :disabled="running" @click="askRestore(run)">
                      <ArchiveRestore class="size-3.5" :stroke-width="1.5" /> {{ $t('Restore') }}
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <p v-else class="text-base-content/60 py-6 text-center text-sm">{{ $t('No backups yet. Use "Back up now" or turn on automatic backups.') }}</p>
        </div>
      </section>
    </div>

    <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-md rounded-[13px] p-0 backdrop:bg-black/40" :aria-label="$t('Restore backup')">
      <form class="space-y-3 p-5" @submit.prevent="confirmRestore">
        <h2 class="text-lg font-semibold">{{ $t('Restore this backup?') }}</h2>
        <p v-if="target" class="text-base-content/70 text-sm">
          {{ $t('The current data is replaced by the backup of :date. The panel stays in maintenance until the restore ends.', { date: formatTime(target.started_at) }) }}
        </p>
        <FormField id="restore-password" :label="$t('Your password')" :error="restore.errors.password">
          <input id="restore-password" v-model="restore.password" type="password" class="input w-full" autocomplete="current-password" required />
        </FormField>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-error btn-sm" :disabled="restore.processing"><ArchiveRestore class="size-4" :stroke-width="1.5" /> {{ $t('Restore') }}</button>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
