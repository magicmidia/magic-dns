<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { X } from 'lucide-vue-next';
import { computed, nextTick, reactive, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import {
    caaContent,
    contentHints,
    hasPriority,
    isValidContent,
    parseCaa,
    parseSrv,
    relativeName,
    srvContent,
    zoneFileLine,
} from '../recordValidation';

export interface RecordRow {
    id: string;
    name: string;
    type: string;
    content: string;
    ttl: number;
    priority: number | null;
    disabled: boolean;
    comment: string | null;
    ptr: boolean;
}

/**
 * Record modal (M-REG): segmented type picker, own fields for MX/SRV/CAA, zone-file line preview and, on a zone that
 * publishes manually, "publish now" × "keep as draft" (`publish_now`, refused by the backend on critical zones).
 */
const props = defineProps<{ zoneId: string; zoneName: string; recordTypes: string[]; defaultTtl: number; manual: boolean; critical: boolean }>();
const emit = defineEmits<{ warnings: [string[]] }>();

const COMMON = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA', 'NS'];
const common = computed(() => COMMON.filter((t) => props.recordTypes.includes(t)));
const others = computed(() => props.recordTypes.filter((t) => !COMMON.includes(t)));

const dialog = ref<HTMLDialogElement | null>(null);
const editing = ref<string | null>(null);
const blank = () => ({ type: 'A', name: '', content: '', ttl: props.defaultTtl, priority: null as number | null, disabled: false, comment: '', ptr: false, publish_now: false });
const form = useForm(blank());
const srv = reactive({ weight: null as number | null, port: null as number | null, target: '' });
const caa = reactive({ flags: 0, tag: 'issue', value: '' });

// SRV/CAA edit their parts; the content sent is composed from them.
const content = computed(() => (form.type === 'SRV' ? srvContent(srv) : form.type === 'CAA' ? caaContent(caa) : form.content));
const contentValid = computed(() =>
    form.type === 'SRV' ? srv.weight !== null && srv.port !== null && srv.target.trim() !== '' : form.type === 'CAA' ? caa.value.trim() !== '' : isValidContent(form.type, form.content),
);
const canSave = computed(() => contentValid.value && (!hasPriority(form.type) || form.priority !== null) && !form.processing);
const preview = computed(() => zoneFileLine({ ...form, content: content.value }, props.zoneName));

const open = async (record: RecordRow | null = null, type?: string) => {
    editing.value = record?.id ?? null;
    form.defaults(record ? { ...record, name: relativeName(record.name, props.zoneName), comment: record.comment ?? '', publish_now: false } : { ...blank(), type: type ?? 'A' });
    form.reset();
    form.clearErrors();
    Object.assign(srv, parseSrv(record?.type === 'SRV' ? record.content : ''));
    Object.assign(caa, record?.type === 'CAA' ? parseCaa(record.content) : { flags: 0, tag: 'issue', value: '' });
    dialog.value?.showModal();
    await nextTick();
    document.getElementById('record-name')?.focus();
};
defineExpose({ open });

const submit = () => {
    const options = {
        preserveScroll: true,
        onSuccess: () => dialog.value?.close(),
        onFlash: (flash: Record<string, unknown>) => emit('warnings', (flash.recordWarnings as string[] | undefined) ?? []),
    };
    const request = form.transform((data) => ({ ...data, content: content.value, priority: hasPriority(data.type) ? data.priority : null, publish_now: props.manual && data.publish_now }));
    const base = `/zones/${props.zoneId}/records`;
    if (editing.value) request.put(`${base}/${editing.value}`, options);
    else request.post(base, options);
};
</script>

<template>
  <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-xl rounded-[13px] p-0 backdrop:bg-black/40" aria-labelledby="record-dialog-title">
    <form class="max-h-[85vh] space-y-3 overflow-y-auto p-5" @submit.prevent="submit">
      <div class="flex items-start gap-2">
        <h2 id="record-dialog-title" class="flex-1 text-lg font-semibold">{{ editing ? $t('Edit record') : $t('New record') }}</h2>
        <button type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Close')" @click="dialog?.close()"><X class="size-4" :stroke-width="1.5" /></button>
      </div>

      <fieldset>
        <legend class="label-text mb-1 text-sm">{{ $t('Type') }}</legend>
        <div class="flex flex-wrap items-center gap-2">
          <div class="join flex-wrap" role="radiogroup" :aria-label="$t('Type')">
            <label v-for="t in common" :key="t" class="join-item btn btn-sm has-focus-visible:ring-primary/60 font-mono has-focus-visible:ring-2" :class="form.type === t ? 'btn-primary' : 'btn-soft'">
              <input v-model="form.type" type="radio" name="record-type" :value="t" class="sr-only" :disabled="!!editing" /> {{ t }}
            </label>
          </div>
          <select
            v-if="others.length"
            class="select select-sm w-32 font-mono"
            :value="others.includes(form.type) ? form.type : ''"
            :aria-label="$t('Other types')"
            :disabled="!!editing"
            @change="form.type = ($event.target as HTMLSelectElement).value || form.type"
          >
            <option value="">{{ $t('Other…') }}</option>
            <option v-for="t in others" :key="t" :value="t">{{ t }}</option>
          </select>
        </div>
      </fieldset>

      <div class="grid gap-3 sm:grid-cols-[1fr_7rem]">
        <FormField id="record-name" :label="$t('Name')" :error="form.errors.name">
          <input id="record-name" v-model="form.name" class="input w-full font-mono" placeholder="@" />
        </FormField>
        <FormField id="record-ttl" label="TTL" :error="form.errors.ttl">
          <input id="record-ttl" v-model.number="form.ttl" type="number" min="0" class="input w-full font-mono" required />
        </FormField>
      </div>

      <div v-if="form.type === 'SRV'" class="grid grid-cols-3 gap-3">
        <FormField id="record-priority" :label="$t('Priority')" :error="form.errors.priority">
          <input id="record-priority" v-model.number="form.priority" type="number" min="0" max="65535" class="input w-full font-mono" required />
        </FormField>
        <FormField id="record-weight" :label="$t('Weight')">
          <input id="record-weight" v-model.number="srv.weight" type="number" min="0" max="65535" class="input w-full font-mono" required />
        </FormField>
        <FormField id="record-port" :label="$t('Port')">
          <input id="record-port" v-model.number="srv.port" type="number" min="0" max="65535" class="input w-full font-mono" required />
        </FormField>
        <FormField id="record-target" :label="$t('Target')" class="col-span-3" :error="form.errors.content">
          <input id="record-target" v-model="srv.target" class="input w-full font-mono" placeholder="sip.example.com." required />
        </FormField>
      </div>
      <div v-else-if="form.type === 'CAA'" class="grid grid-cols-[5rem_9rem_1fr] gap-3">
        <FormField id="record-caa-flags" :label="$t('Flags')">
          <select id="record-caa-flags" v-model.number="caa.flags" class="select w-full font-mono">
            <option :value="0">0</option>
            <option :value="128">128</option>
          </select>
        </FormField>
        <FormField id="record-caa-tag" :label="$t('Tag')">
          <select id="record-caa-tag" v-model="caa.tag" class="select w-full font-mono">
            <option v-for="tag in ['issue', 'issuewild', 'iodef']" :key="tag" :value="tag">{{ tag }}</option>
          </select>
        </FormField>
        <FormField id="record-caa-value" :label="$t('Value')" :error="form.errors.content">
          <input id="record-caa-value" v-model="caa.value" class="input w-full font-mono" :placeholder="caa.tag === 'iodef' ? 'mailto:security@example.com' : 'letsencrypt.org'" required />
        </FormField>
      </div>
      <div v-else class="grid gap-3" :class="{ 'grid-cols-[6rem_1fr]': form.type === 'MX' }">
        <FormField v-if="form.type === 'MX'" id="record-priority" :label="$t('Priority')" :error="form.errors.priority">
          <input id="record-priority" v-model.number="form.priority" type="number" min="0" max="65535" class="input w-full font-mono" required />
        </FormField>
        <FormField id="record-content" :label="form.type === 'MX' ? $t('Mail server') : $t('Content')" :error="form.errors.content">
          <input
            id="record-content"
            v-model="form.content"
            class="input w-full font-mono"
            :class="{ 'is-invalid': form.content && !contentValid }"
            :aria-invalid="!!form.content && !contentValid"
            :placeholder="contentHints[form.type] ?? ''"
            required
          />
        </FormField>
      </div>

      <FormField id="record-comment" :label="$t('Comment')" :error="form.errors.comment">
        <input id="record-comment" v-model="form.comment" class="input w-full" maxlength="255" :placeholder="$t('Comment (optional)')" />
      </FormField>
      <label v-if="form.type === 'A' || form.type === 'AAAA'" class="flex w-fit cursor-pointer items-center gap-2 text-sm">
        <input v-model="form.ptr" type="checkbox" class="checkbox checkbox-sm" /> {{ $t('Create PTR in the reverse zone') }}
      </label>

      <div>
        <p class="label-text mb-1 text-sm">{{ $t('Zone file preview') }}</p>
        <pre class="bg-base-200 overflow-x-auto rounded-lg p-2 font-mono text-xs" aria-live="polite">{{ preview }}</pre>
      </div>

      <fieldset v-if="manual" class="space-y-1">
        <legend class="label-text mb-1 text-sm">{{ $t('Publication') }}</legend>
        <label class="flex cursor-pointer items-center gap-2 text-sm">
          <input v-model="form.publish_now" type="radio" class="radio radio-sm" :value="false" /> {{ $t('Keep as draft') }}
        </label>
        <label class="flex items-center gap-2 text-sm" :class="critical ? 'opacity-50' : 'cursor-pointer'">
          <input v-model="form.publish_now" type="radio" class="radio radio-sm" :value="true" :disabled="critical" /> {{ $t('Publish immediately') }}
        </label>
        <p v-if="critical" class="text-base-content/60 text-xs">{{ $t('Changes to a critical zone are published after approval.') }}</p>
        <p v-if="form.errors.publish_now" class="text-error text-xs" role="alert">{{ form.errors.publish_now }}</p>
      </fieldset>

      <p v-for="(message, field) in form.errors" v-show="!['name', 'ttl', 'content', 'priority', 'comment', 'publish_now'].includes(String(field))" :key="field" class="text-error text-xs" role="alert">
        {{ message }}
      </p>

      <div class="flex justify-end gap-2 pt-1">
        <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
        <button type="submit" class="btn btn-primary btn-sm" :disabled="!canSave">{{ $t('Save') }}</button>
      </div>
    </form>
  </dialog>
</template>
