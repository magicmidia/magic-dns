<script setup lang="ts">
import { usePage } from '@inertiajs/vue3';
import { useClipboard } from '@vueuse/core';
import { Copy, ExternalLink } from 'lucide-vue-next';
import { computed, reactive, ref, watch } from 'vue';
import FormField from '@/Components/FormField.vue';
import type { SharedProps } from '@/types';

/** "Report a problem" (docs/16 C40, M-BUG): stored locally; the browser opens the pre-filled tracker issue. */
const open = defineModel<boolean>('open', { required: true });
const page = usePage<SharedProps>();
const dialog = ref<HTMLDialogElement | null>(null);

const KINDS = ['bug', 'ui', 'performance', 'docs', 'other'] as const;
const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
const blank = () => ({ title: '', kind: 'bug', severity: 'medium', description: '', include_context: true });
const form = reactive(blank());
const errors = ref<Record<string, string>>({});
const sending = ref(false);
const failed = ref(false);
const result = ref<{ issue_url: string | null; text: string } | null>(null);
const recent = ref<{ id: string; title: string; kind: string; severity: string; status: string; created_at: string }[]>([]);
const { copy, copied } = useClipboard();

// Shown before sending; only these keys are kept by the server (it adds the version).
const context = computed(() => ({
    route: page.url.split('?')[0],
    browser: navigator.userAgent,
    viewport: `${window.innerWidth}×${window.innerHeight}`,
    locale: document.documentElement.lang,
}));

watch(open, async (value) => {
    if (!value) return dialog.value?.close();
    Object.assign(form, blank());
    errors.value = {};
    result.value = null;
    failed.value = false;
    dialog.value?.showModal();
    try {
        recent.value = (await window.axios.get('/bug-reports')).data.data;
    } catch {
        recent.value = [];
    }
});

const send = async () => {
    sending.value = true;
    errors.value = {};
    failed.value = false;
    try {
        const { include_context, ...fields } = form;
        const { data } = await window.axios.post('/bug-reports', { ...fields, context: include_context ? context.value : null });
        result.value = data;
        if (data.issue_url) window.open(data.issue_url, '_blank', 'noopener');
    } catch (error) {
        const response = (error as { response?: { status: number; data?: { errors?: Record<string, string[]> } } }).response;
        if (response?.status === 422) errors.value = Object.fromEntries(Object.entries(response.data?.errors ?? {}).map(([k, v]) => [k, v[0]]));
        else failed.value = true;
    } finally {
        sending.value = false;
    }
};
</script>

<template>
  <dialog
    ref="dialog"
    class="bg-base-100 text-base-content m-auto w-full max-w-lg rounded-[13px] p-0 backdrop:bg-black/40"
    aria-labelledby="bug-title"
    @close="open = false"
  >
    <div class="space-y-3 p-5">
      <h2 id="bug-title" class="text-lg font-semibold">{{ $t('Report a problem') }}</h2>

      <template v-if="result">
        <p class="alert alert-soft alert-success text-sm" role="status">{{ $t('Report saved.') }}</p>
        <p v-if="result.issue_url" class="text-sm">
          {{ $t('The issue opened in a new tab. If it did not open:') }}
          <a :href="result.issue_url" target="_blank" rel="noopener" class="link link-primary inline-flex items-center gap-1">{{ $t('Open issue') }} <ExternalLink class="size-3.5" :stroke-width="1.5" /></a>
        </p>
        <div>
          <div class="mb-1 flex items-center">
            <span class="text-sm">{{ $t('Report text') }}</span>
            <button type="button" class="btn btn-text btn-xs ml-auto" @click="copy(result.text)"><Copy class="size-3.5" :stroke-width="1.5" /> {{ copied ? $t('Copied.') : $t('Copy') }}</button>
          </div>
          <pre class="bg-base-200 max-h-60 overflow-auto whitespace-pre-wrap rounded-lg p-3 font-mono text-xs">{{ result.text }}</pre>
        </div>
        <div class="flex justify-end"><button type="button" class="btn btn-primary btn-sm" @click="open = false">{{ $t('Close') }}</button></div>
      </template>

      <form v-else class="space-y-3" @submit.prevent="send">
        <FormField id="bug-title-input" :label="$t('Title')" :error="errors.title">
          <input id="bug-title-input" v-model="form.title" class="input w-full" maxlength="200" required />
        </FormField>
        <div class="grid gap-3 sm:grid-cols-2">
          <FormField id="bug-kind" :label="$t('Kind')" :error="errors.kind">
            <select id="bug-kind" v-model="form.kind" class="select w-full">
              <option v-for="k in KINDS" :key="k" :value="k">{{ $t(`bug.kind.${k}`) }}</option>
            </select>
          </FormField>
          <FormField id="bug-severity" :label="$t('Severity')" :error="errors.severity">
            <select id="bug-severity" v-model="form.severity" class="select w-full">
              <option v-for="s in SEVERITIES" :key="s" :value="s">{{ $t(`bug.severity.${s}`) }}</option>
            </select>
          </FormField>
        </div>
        <FormField id="bug-description" :label="$t('Description')" :error="errors.description">
          <textarea id="bug-description" v-model="form.description" class="textarea w-full" rows="5" maxlength="10000" required :placeholder="$t('What happened, what you expected and how to reproduce it.')" />
        </FormField>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="form.include_context" type="checkbox" class="checkbox checkbox-sm" aria-controls="bug-context" />
          {{ $t('Include technical data') }}
        </label>
        <dl v-if="form.include_context" id="bug-context" class="bg-base-200 grid gap-1 rounded-lg p-3 text-xs">
          <div class="flex gap-2"><dt class="text-base-content/60 w-20 shrink-0">{{ $t('Version') }}</dt><dd class="font-mono">{{ page.props.app.version }}</dd></div>
          <div v-for="(value, key) in context" :key="key" class="flex gap-2">
            <dt class="text-base-content/60 w-20 shrink-0">{{ $t(`bug.context.${key}`) }}</dt>
            <dd class="min-w-0 break-all font-mono">{{ value }}</dd>
          </div>
        </dl>
        <p v-if="failed" class="text-error text-sm" role="alert">{{ $t('The report could not be sent. Try again.') }}</p>
        <div class="flex justify-end gap-2 pt-1">
          <button type="button" class="btn btn-text btn-sm" @click="open = false">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="sending">
            <span v-if="sending" class="loading loading-spinner loading-xs" aria-hidden="true" />{{ $t('Send') }}
          </button>
        </div>
      </form>

      <div v-if="recent.length && !result" class="border-base-300 border-t pt-3">
        <h3 class="text-base-content/60 mb-1 text-xs font-medium uppercase tracking-wide">{{ $t('Your recent reports') }}</h3>
        <ul class="space-y-1 text-sm">
          <li v-for="r in recent.slice(0, 5)" :key="r.id" class="flex items-center gap-2">
            <span class="min-w-0 flex-1 truncate">{{ r.title }}</span>
            <span class="badge badge-soft badge-sm">{{ $t(`bug.severity.${r.severity}`) }}</span>
            <span class="text-base-content/50 text-xs">{{ new Date(r.created_at).toLocaleDateString() }}</span>
          </li>
        </ul>
      </div>
    </div>
  </dialog>
</template>
