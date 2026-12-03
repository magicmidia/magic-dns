<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { Eye, Upload, X } from 'lucide-vue-next';
import { ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import DiffView, { type ZoneDiff } from './DiffView.vue';

interface ImportPreview {
    zone_id: string | null;
    name: string;
    serial: number | null;
    diff: ZoneDiff;
    warnings: string[];
}

/**
 * `url`: `/zones/{id}/import` (into the zone) or `/zones/import` (new zone, `views` given). Source: a file/pasted text
 * or an AXFR from a server (docs/16 M-ZONAS/C34, optionally TSIG-signed); options: replace the existing records or
 * only add the new ones, and ignore the file's SOA/NS. The preview (dry run) validates before applying.
 */
const props = defineProps<{ url: string; zoneName?: string; views?: { id: string; name: string }[]; tsigKeys?: { id: string; name: string }[] }>();

const dialog = ref<HTMLDialogElement | null>(null);
const preview = ref<ImportPreview | null>(null);
const source = ref<'file' | 'axfr'>('file');
const form = useForm({ format: 'bind', content: '', name: '', view: '', dry_run: true, server: '', axfr_zone: '', tsig_key: '', replace: true, skip_soa_ns: false });
const formats = [
    { value: 'bind', label: 'BIND (RFC 1035)' },
    { value: 'json', label: 'JSON' },
    { value: 'yaml', label: 'YAML' },
];

const openDialog = () => {
    preview.value = null;
    dialog.value?.showModal();
};

const readFile = async (event: Event) => {
    const file = (event.target as HTMLInputElement).files?.[0];
    if (!file) return;
    form.content = await file.text();
    const ext = file.name.split('.').pop()?.toLowerCase();
    if (ext === 'json') form.format = 'json';
    else if (ext === 'yaml' || ext === 'yml') form.format = 'yaml';
    else form.format = 'bind';
    preview.value = null;
};

const send = (dryRun: boolean) =>
    form
        .transform(({ server, axfr_zone, tsig_key, ...data }) => ({
            ...data,
            ...(source.value === 'axfr' ? { format: 'axfr', content: null, server, axfr_zone: axfr_zone || null, tsig_key: tsig_key || null } : {}),
            dry_run: dryRun,
            name: data.name || null,
            view: data.view || null,
        }))
        .post(props.url, {
            preserveScroll: true,
            onFlash: (flash) => {
                if (dryRun) preview.value = (flash.importPreview as ImportPreview | undefined) ?? null;
            },
            onSuccess: () => {
                if (!dryRun) {
                    dialog.value?.close();
                    form.reset();
                    preview.value = null;
                }
            },
        });
</script>

<template>
  <div>
    <button type="button" class="btn btn-soft btn-sm" @click="openDialog">
      <Upload class="size-4" :stroke-width="1.5" /> {{ views ? $t('Import zone') : $t('Import') }}
    </button>

    <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-3xl rounded-[13px] p-0 backdrop:bg-black/40">
      <form class="space-y-3 p-5" @submit.prevent="send(true)">
        <div class="flex items-start gap-2">
          <h2 class="flex-1 text-lg font-semibold">{{ views ? $t('Import as new zone') : $t('Import into :zone', { zone: zoneName ?? '' }) }}</h2>
          <button type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Close')" @click="dialog?.close()"><X class="size-4" :stroke-width="1.5" /></button>
        </div>
        <p v-if="!views" class="text-base-content/60 text-xs">
          {{ $t('Only the SOA timers are taken from the file; DNSSEC records are ignored.') }}
        </p>

        <div class="flex flex-wrap gap-4 text-sm" role="radiogroup" :aria-label="$t('Source')">
          <label class="flex cursor-pointer items-center gap-2"><input v-model="source" type="radio" class="radio radio-sm" value="file" @change="preview = null" /> {{ $t('File or pasted text') }}</label>
          <label class="flex cursor-pointer items-center gap-2"><input v-model="source" type="radio" class="radio radio-sm" value="axfr" @change="preview = null" /> {{ $t('AXFR from a server') }}</label>
        </div>

        <div class="grid gap-3 sm:grid-cols-3">
          <FormField v-if="source === 'file'" id="import-format" :label="$t('Format')" :error="form.errors.format">
            <select id="import-format" v-model="form.format" class="select select-sm w-full" @change="preview = null">
              <option v-for="f in formats" :key="f.value" :value="f.value">{{ f.label }}</option>
            </select>
          </FormField>
          <template v-if="views">
            <FormField id="import-name" :label="$t('Zone name (empty = from the file)')" :error="form.errors.name">
              <input id="import-name" v-model="form.name" class="input input-sm w-full font-mono" placeholder="example.com" @input="preview = null" />
            </FormField>
            <FormField v-if="views.length > 1" id="import-view" :label="$t('View')" :error="form.errors.view">
              <select id="import-view" v-model="form.view" class="select select-sm w-full" @change="preview = null">
                <option value="">default</option>
                <option v-for="v in views.filter((v) => v.name !== 'default')" :key="v.id" :value="v.id">{{ v.name }}</option>
              </select>
            </FormField>
          </template>
        </div>

        <div v-if="source === 'axfr'" class="grid gap-3 sm:grid-cols-3">
          <FormField id="import-server" :label="$t('Server (host[:port])')" :error="form.errors.server">
            <input id="import-server" v-model="form.server" class="input input-sm w-full font-mono" placeholder="192.0.2.53" required maxlength="261" @input="preview = null" />
          </FormField>
          <FormField id="import-axfr-zone" :label="$t('Zone on the server (empty = same name)')" :error="form.errors.axfr_zone">
            <input id="import-axfr-zone" v-model="form.axfr_zone" class="input input-sm w-full font-mono" maxlength="253" @input="preview = null" />
          </FormField>
          <FormField id="import-tsig" :label="$t('TSIG key')" :error="form.errors.tsig_key">
            <select id="import-tsig" v-model="form.tsig_key" class="select select-sm w-full" @change="preview = null">
              <option value="">{{ $t('None') }}</option>
              <option v-for="k in tsigKeys ?? []" :key="k.id" :value="k.id">{{ k.name }}</option>
            </select>
          </FormField>
        </div>

        <FormField v-if="source === 'file'" id="import-file" :label="$t('File')">
          <input id="import-file" type="file" class="input input-sm w-full" accept=".zone,.db,.txt,.json,.yaml,.yml,text/*,application/json" @change="readFile" />
        </FormField>
        <FormField v-if="source === 'file'" id="import-content" :label="$t('Content (or paste here)')" :error="form.errors.content">
          <textarea
            id="import-content"
            v-model="form.content"
            rows="8"
            class="textarea w-full font-mono text-xs"
            spellcheck="false"
            placeholder="$ORIGIN example.com.&#10;$TTL 3600&#10;www  IN  A  192.0.2.10"
            required
            @input="preview = null"
          />
        </FormField>

        <div class="flex flex-wrap gap-x-6 gap-y-2 text-sm">
          <label v-if="!views" class="flex cursor-pointer items-center gap-2">
            <input v-model="form.replace" type="checkbox" class="checkbox checkbox-sm" @change="preview = null" /> {{ $t('Replace existing records') }}
          </label>
          <label class="flex cursor-pointer items-center gap-2">
            <input v-model="form.skip_soa_ns" type="checkbox" class="checkbox checkbox-sm" @change="preview = null" /> {{ $t('Ignore SOA and NS') }}
          </label>
        </div>
        <p v-if="!views" class="text-base-content/60 -mt-1 text-xs">
          {{ form.replace ? $t('The import replaces the enabled records of the zone.') : $t('The zone keeps its records; only the new ones are added.') }}
        </p>

        <div v-if="preview" class="border-base-300 space-y-2 rounded-lg border p-3">
          <h3 class="text-sm font-medium">{{ $t('Preview') }} · <span class="font-mono">{{ preview.name }}</span></h3>
          <ul v-if="preview.warnings.length" class="alert alert-soft alert-warning block space-y-0.5 text-xs" role="status">
            <li v-for="(w, i) in preview.warnings" :key="i" class="font-mono">{{ w }}</li>
          </ul>
          <div class="max-h-[40vh] overflow-y-auto"><DiffView :diff="preview.diff" :zone-name="preview.name" /></div>
        </div>

        <div class="flex justify-end gap-2 pt-1">
          <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-soft btn-sm" :disabled="form.processing || (source === 'file' ? !form.content : !form.server)">
            <Eye class="size-4" :stroke-width="1.5" /> {{ $t('Preview') }}
          </button>
          <button type="button" class="btn btn-primary btn-sm" :disabled="form.processing || !preview" @click="send(false)">
            {{ $t('Apply import') }}
          </button>
        </div>
      </form>
    </dialog>
  </div>
</template>
