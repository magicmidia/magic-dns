<script setup lang="ts">
import { Head, router, useForm } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { Pencil, Play, Plus, Trash2, X } from 'lucide-vue-next';
import { computed, reactive, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import IntegrationsTabs from '@/Components/IntegrationsTabs.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import { API_STEPS, normalizePath, pathParams, stepError, stepOfErrors } from '../publicApiForm';

interface PublicApi {
    id: string;
    name: string;
    description: string | null;
    method: 'GET' | 'POST';
    path: string;
    source: string;
    format: string;
    fields: string[];
    include_internal: boolean;
    include_reverse: boolean;
    auth: string;
    rpm: number;
    daily_quota: number;
    cache_ttl: number;
    cors: string;
    published: boolean;
    log_calls: boolean;
    params: string[];
    calls_24h: number;
    denied_24h: number;
}

const props = defineProps<{
    apis: PublicApi[];
    kpis: { calls_24h: number; denied_24h: number; published: number; drafts: number };
    sources: string[];
    formats: string[];
    auths: string[];
    fields: string[];
    baseUrl: string;
}>();

const sourceLabels: Record<string, string> = { domains: 'Domains (external zones)', availability: 'Name availability', records: 'DNS records', status: 'Servers and status' };
const formatLabels: Record<string, string> = { json: 'JSON', json_text: 'JSON and text (whois style)', json_xml: 'JSON and XML' };
const authLabels: Record<string, [string, string]> = {
    public: ['Public', 'No credential; limited per IP.'],
    key: ['API key', 'X-API-Key header; limited per key.'],
    key_origin: ['Key + origin', 'A valid key, only from the authorized origins.'],
};
const fieldLabels: Record<string, [string, string]> = {
    status: ['Domain status', 'Active, propagating or suspended.'],
    nameservers: ['Name servers (NS)', 'The external authoritative servers.'],
    dnssec: ['DNSSEC', 'Signing state and DS record.'],
    dates: ['Dates and serial', 'Last change and SOA serial.'],
    records: ['Zone records', 'Public A, AAAA, MX and TXT.'],
    contact: ['Technical contact', 'E-mail of the person in charge; check privacy rules (LGPD) before exposing it.'],
};
const pathHints: Record<string, string> = {
    domains: '/public/v1/whois/{domain}',
    availability: '/public/v1/available/{name}',
    records: '/public/v1/records/{zone}/{name}',
    status: '/public/v1/status',
};
const fmt = (n: number) => n.toLocaleString();
const options = { preserveScroll: true };

// ---- 3-step form ----
const dialog = ref<HTMLDialogElement | null>(null);
const step = ref(0);
const stepMessage = ref<string | null>(null);
const editing = ref<PublicApi | null>(null);
const blank = () => ({
    name: '', description: '', method: 'GET' as 'GET' | 'POST', path: '', source: props.sources[0] ?? 'domains', format: props.formats[0] ?? 'json',
    fields: ['status', 'nameservers', 'dnssec', 'dates'] as string[], include_internal: false, include_reverse: false,
    auth: props.auths[0] ?? 'public', rpm: 60 as number | string, daily_quota: 10000 as number | string, cache_ttl: 60 as number | string, cors: '*', published: false, log_calls: true,
});
const form = useForm(blank());
const open = (api: PublicApi | null) => {
    editing.value = api;
    step.value = 0;
    stepMessage.value = null;
    form.defaults(api ? { ...blank(), ...api, description: api.description ?? '', fields: [...api.fields] } : blank());
    form.reset();
    form.clearErrors();
    dialog.value?.showModal();
};
const next = () => {
    stepMessage.value = stepError(step.value, form);
    if (!stepMessage.value) step.value++;
};
const save = () => {
    // Check every step; open the first one that is wrong.
    const bad = API_STEPS.findIndex((_, i) => stepError(i, form));
    if (bad >= 0) {
        step.value = bad;
        stepMessage.value = stepError(bad, form);
        return;
    }
    stepMessage.value = null;
    const done = {
        ...options,
        onSuccess: () => dialog.value?.close(),
        onError: (errors: Record<string, string>) => {
            const index = stepOfErrors(errors);
            if (index >= 0) step.value = index;
        },
    };
    form.transform((d) => ({ ...d, path: normalizePath(d.path), description: d.description || null, cors: d.cors.trim() }));
    if (editing.value) form.put(`/integrations/apis/${editing.value.id}`, done);
    else form.post('/integrations/apis', done);
};
const stepHasError = (index: number) => Object.keys(form.errors).some((key) => (API_STEPS[index].fields as readonly string[]).includes(key.split('.')[0]));
const remove = (api: PublicApi) => {
    if (!confirm(trans('Delete the API :name? Calls to :path start answering 404.', { name: api.name, path: api.path }))) return;
    router.delete(`/integrations/apis/${api.id}`, { ...options, onSuccess: () => dialog.value?.close() });
};

// ---- Test console ----
const consoleApiId = ref(props.apis[0]?.id ?? '');
const consoleApi = computed(() => props.apis.find((a) => a.id === consoleApiId.value) ?? null);
const consoleParams = reactive<Record<string, string>>({});
const consolePage = ref(1);
const consoleFormat = ref('json');
const consoleFormats = computed(() => ({ json: ['json'], json_text: ['json', 'text'], json_xml: ['json', 'xml'] })[consoleApi.value?.format ?? 'json'] ?? ['json']);
const requestLine = computed(() => {
    const api = consoleApi.value;
    if (!api) return '';
    const path = api.path.replace(/\{([a-z_][a-z0-9_]*)\}/gi, (_, name: string) => encodeURIComponent(consoleParams[name] || `{${name}}`));
    const query = new URLSearchParams({ ...(consolePage.value > 1 ? { page: String(consolePage.value) } : {}), ...(consoleFormat.value !== 'json' ? { format: consoleFormat.value } : {}) }).toString();
    return `${api.method} ${props.baseUrl.replace(/\/$/, '')}${path}${query ? `?${query}` : ''}\n${api.auth === 'public' ? '' : 'X-API-Key: mdns_…'}`.trim();
});
const result = ref<{ api_id: string; status: number; content_type: string | null; body: string } | null>(null);
const running = ref(false);
const run = () => {
    const api = consoleApi.value;
    if (!api) return;
    const params = Object.fromEntries(api.params.map((name) => [name, consoleParams[name] ?? '']));
    router.post(`/integrations/apis/${api.id}/console`, { params, page: consolePage.value, format: consoleFormat.value }, {
        ...options,
        onStart: () => (running.value = true),
        onFinish: () => (running.value = false),
        onFlash: (flash) => (result.value = (flash.apiTest as typeof result.value | undefined) ?? null),
    });
};
const prettyBody = computed(() => {
    if (!result.value) return '';
    try {
        return result.value.content_type?.includes('json') ? JSON.stringify(JSON.parse(result.value.body), null, 2) : result.value.body;
    } catch {
        return result.value.body;
    }
});
const statusClass = (status: number) => (status < 300 ? 'badge-success' : status < 500 ? 'badge-warning' : 'badge-error');
</script>

<template>
  <Head :title="$t('Query APIs')" />
  <AppLayout :title="$t('Integrations & APIs')">
    <IntegrationsTabs current="/integrations/apis" />

    <div class="mb-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <div class="card border-base-300 border p-4">
        <p class="text-base-content/60 text-xs font-medium">{{ $t('Calls (24 h)') }}</p>
        <p class="mt-1 text-2xl font-semibold tabular-nums">{{ fmt(kpis.calls_24h) }}</p>
      </div>
      <div class="card border-base-300 border p-4">
        <p class="text-base-content/60 text-xs font-medium">{{ $t('Denied (24 h)') }}</p>
        <p class="mt-1 text-2xl font-semibold tabular-nums" :class="{ 'text-warning': kpis.denied_24h }">{{ fmt(kpis.denied_24h) }}</p>
      </div>
      <div class="card border-base-300 border p-4">
        <p class="text-base-content/60 text-xs font-medium">{{ $t('Published APIs') }}</p>
        <p class="mt-1 text-2xl font-semibold tabular-nums">{{ kpis.published }}</p>
      </div>
      <div class="card border-base-300 border p-4">
        <p class="text-base-content/60 text-xs font-medium">{{ $t('Drafts') }}</p>
        <p class="mt-1 text-2xl font-semibold tabular-nums">{{ kpis.drafts }}</p>
      </div>
    </div>

    <section class="card border-base-300 mb-4 border" aria-labelledby="apis-title">
      <div class="flex flex-wrap items-start gap-2 p-4 pb-3">
        <div class="min-w-0 flex-1">
          <h2 id="apis-title" class="font-semibold">{{ $t('Query APIs') }}</h2>
          <p class="text-base-content/60 text-sm">{{ $t('Read-only endpoints under :url for sites, portals and third-party systems.', { url: baseUrl }) }}</p>
        </div>
        <button type="button" class="btn btn-primary btn-sm" @click="open(null)"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('New API') }}</button>
      </div>
      <div class="overflow-x-auto">
        <table class="table-sm table">
          <thead>
            <tr>
              <th>API</th><th>{{ $t('Method') }}</th><th>{{ $t('Access') }}</th><th>{{ $t('Limit') }}</th>
              <th class="text-right">{{ $t('Calls (24 h)') }}</th><th>{{ $t('Status') }}</th><th><span class="sr-only">{{ $t('Actions') }}</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="api in apis" :key="api.id">
              <td class="max-w-80">
                <div class="truncate font-medium">{{ api.name }}</div>
                <div class="text-base-content/60 truncate font-mono text-xs">{{ api.path }}</div>
              </td>
              <td><span class="badge badge-soft badge-primary badge-sm font-mono">{{ api.method }}</span></td>
              <td class="whitespace-nowrap">{{ $t(authLabels[api.auth]?.[0] ?? api.auth) }}</td>
              <td class="text-base-content/70 whitespace-nowrap text-xs">{{ $t(':rpm/min', { rpm: fmt(api.rpm) }) }}<template v-if="api.daily_quota"> · {{ $t(':quota/day', { quota: fmt(api.daily_quota) }) }}</template></td>
              <td class="text-right font-mono tabular-nums">
                {{ fmt(api.calls_24h) }}
                <span v-if="api.denied_24h" class="text-warning block text-xs">{{ $t(':count denied', { count: fmt(api.denied_24h) }) }}</span>
              </td>
              <td>
                <span v-if="api.published" class="badge badge-soft badge-success badge-sm">{{ $t('Published') }}</span>
                <span v-else class="badge badge-soft badge-sm">{{ $t('Draft') }}</span>
              </td>
              <td class="whitespace-nowrap text-right">
                <button type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('Test :name', { name: api.name })" :title="$t('Test')" @click="consoleApiId = api.id"><Play class="size-4" :stroke-width="1.5" /></button>
                <button type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit :name', { name: api.name })" @click="open(api)"><Pencil class="size-4" :stroke-width="1.5" /></button>
                <button type="button" class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete :name', { name: api.name })" @click="remove(api)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
              </td>
            </tr>
            <tr v-if="!apis.length">
              <td colspan="7" class="text-base-content/60 py-8 text-center">{{ $t('No query APIs yet. Use "New API" to create the first one.') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section v-if="apis.length" class="card border-base-300 border" aria-labelledby="console-title">
      <form class="card-body gap-3" @submit.prevent="run">
        <div>
          <h2 id="console-title" class="font-semibold">{{ $t('Test console') }}</h2>
          <p class="text-base-content/60 text-sm">{{ $t('Runs the API (draft or published) the way a site would call it, without key or limits.') }}</p>
        </div>
        <div class="grid gap-3 sm:grid-cols-[minmax(12rem,1fr)_auto_auto]">
          <FormField id="console-api" :label="$t('API')">
            <select id="console-api" v-model="consoleApiId" class="select w-full" @change="result = null">
              <option v-for="api in apis" :key="api.id" :value="api.id">{{ api.name }} · {{ api.path }}</option>
            </select>
          </FormField>
          <FormField id="console-format" :label="$t('Format')">
            <select id="console-format" v-model="consoleFormat" class="select w-full font-mono">
              <option v-for="f in consoleFormats" :key="f" :value="f">{{ f }}</option>
            </select>
          </FormField>
          <FormField id="console-page" :label="$t('Page')">
            <input id="console-page" v-model.number="consolePage" type="number" min="1" class="input w-24 font-mono" />
          </FormField>
        </div>
        <div v-if="consoleApi?.params.length" class="grid gap-3 sm:grid-cols-2">
          <FormField v-for="name in consoleApi.params" :id="`console-${name}`" :key="name" :label="`{${name}}`">
            <input :id="`console-${name}`" v-model="consoleParams[name]" class="input w-full font-mono text-sm" maxlength="255" spellcheck="false" />
          </FormField>
        </div>
        <div class="flex justify-end">
          <button type="submit" class="btn btn-primary btn-sm" :disabled="running || !consoleApi"><Play class="size-4" :stroke-width="1.5" /> {{ running ? $t('Running…') : $t('Run') }}</button>
        </div>
        <div class="grid items-start gap-4 lg:grid-cols-2">
          <div class="min-w-0">
            <h3 class="mb-2 text-sm font-semibold">{{ $t('Request') }}</h3>
            <pre class="bg-base-200 border-base-300 overflow-x-auto rounded-lg border p-3 font-mono text-xs">{{ requestLine }}</pre>
          </div>
          <div class="min-w-0" aria-live="polite">
            <h3 class="mb-2 flex flex-wrap items-center gap-2 text-sm font-semibold">
              {{ $t('Response') }}
              <template v-if="result && result.api_id === consoleApiId">
                <span class="badge badge-soft badge-sm font-mono" :class="statusClass(result.status)">{{ result.status }}</span>
                <span class="text-base-content/60 font-mono text-xs font-normal">{{ result.content_type }}</span>
              </template>
            </h3>
            <pre v-if="result && result.api_id === consoleApiId" class="bg-base-200 border-base-300 max-h-96 overflow-auto rounded-lg border p-3 font-mono text-xs">{{ prettyBody }}</pre>
            <p v-else class="text-base-content/60 border-base-300 rounded-lg border border-dashed p-3 text-sm">{{ $t('Run the API to see the response.') }}</p>
          </div>
        </div>
      </form>
    </section>

    <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-3xl rounded-[13px] p-0 backdrop:bg-black/40" aria-labelledby="api-form-title">
      <form class="flex flex-col sm:flex-row" novalidate @submit.prevent="save">
        <nav class="bg-base-200/60 border-base-300 shrink-0 border-b p-4 sm:w-48 sm:border-b-0 sm:border-r" :aria-label="$t('Steps')">
          <h2 id="api-form-title" class="mb-3 text-base font-semibold">{{ editing ? $t('Edit API') : $t('New query API') }}</h2>
          <ol class="flex gap-1 sm:flex-col">
            <li v-for="(s, i) in API_STEPS" :key="s.label">
              <button
                type="button"
                class="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-sm"
                :class="i === step ? 'bg-primary/10 text-primary font-medium' : 'hover:bg-base-300/50'"
                :aria-current="i === step ? 'step' : undefined"
                @click="(stepMessage = null), (step = i)"
              >
                <span class="flex size-5 shrink-0 items-center justify-center rounded-full border border-current font-mono text-[11px]">{{ i + 1 }}</span>
                <span class="max-sm:sr-only">{{ $t(s.label) }}</span>
                <span v-if="stepHasError(i)" class="bg-error ml-auto size-1.5 rounded-full" :aria-label="$t('Has errors')" />
              </button>
            </li>
          </ol>
        </nav>

        <div class="min-w-0 flex-1 space-y-3 p-5">
          <div class="flex items-center">
            <p class="text-base-content/60 text-sm">{{ $t('Read-only endpoint published under :url.', { url: baseUrl }) }}</p>
            <button type="button" class="btn btn-text btn-sm btn-square ml-auto" :aria-label="$t('Close')" @click="dialog?.close()"><X class="size-4" :stroke-width="1.5" /></button>
          </div>
          <p v-if="stepMessage" class="alert alert-soft alert-error py-2 text-sm" role="alert">{{ $t(stepMessage) }}</p>

          <template v-if="step === 0">
            <FormField id="api-name" :label="$t('Name')" :error="form.errors.name">
              <input id="api-name" v-model="form.name" class="input w-full" maxlength="120" :placeholder="$t('Domain lookup (whois)')" />
            </FormField>
            <div class="grid gap-3 sm:grid-cols-[7rem_1fr]">
              <FormField id="api-method" :label="$t('Method')" :error="form.errors.method">
                <select id="api-method" v-model="form.method" class="select w-full font-mono"><option>GET</option><option>POST</option></select>
              </FormField>
              <FormField id="api-path" :label="$t('Path')" :error="form.errors.path">
                <input id="api-path" v-model="form.path" class="input w-full font-mono text-sm" maxlength="255" :placeholder="pathHints[form.source]" spellcheck="false" aria-describedby="api-path-help" />
                <p id="api-path-help" class="text-base-content/60 mt-1 text-xs">{{ $t('Use {parameter} for values in the URL.') }}</p>
              </FormField>
            </div>
            <div class="grid gap-3 sm:grid-cols-2">
              <FormField id="api-source" :label="$t('Data source')" :error="form.errors.source">
                <select id="api-source" v-model="form.source" class="select w-full">
                  <option v-for="s in sources" :key="s" :value="s">{{ $t(sourceLabels[s] ?? s) }}</option>
                </select>
              </FormField>
              <FormField id="api-format" :label="$t('Response format')" :error="form.errors.format">
                <select id="api-format" v-model="form.format" class="select w-full">
                  <option v-for="f in formats" :key="f" :value="f">{{ $t(formatLabels[f] ?? f) }}</option>
                </select>
              </FormField>
            </div>
            <FormField id="api-desc" :label="$t('Description')" :error="form.errors.description">
              <textarea id="api-desc" v-model="form.description" rows="2" maxlength="1000" class="textarea w-full" :placeholder="$t('Shown in the public documentation of the API.')" />
            </FormField>
          </template>

          <template v-else-if="step === 1">
            <fieldset class="space-y-2">
              <legend class="mb-1 text-sm font-semibold">{{ $t('Response fields') }}</legend>
              <p class="text-base-content/60 text-xs">{{ $t('Only the checked fields leave through the API.') }}</p>
              <label v-for="f in fields" :key="f" class="flex cursor-pointer items-start gap-3 text-sm">
                <input v-model="form.fields" type="checkbox" :value="f" class="switch switch-primary switch-sm mt-0.5" />
                <span><span class="font-medium">{{ $t(fieldLabels[f]?.[0] ?? f) }}</span><span class="text-base-content/60 block text-xs">{{ $t(fieldLabels[f]?.[1] ?? '') }}</span></span>
              </label>
              <p v-if="form.errors.fields" class="text-error text-xs" role="alert">{{ form.errors.fields }}</p>
            </fieldset>
            <fieldset class="space-y-2 pt-2">
              <legend class="mb-1 text-sm font-semibold">{{ $t('Scope') }}</legend>
              <label class="flex cursor-pointer items-start gap-3 text-sm">
                <input v-model="form.include_internal" type="checkbox" class="switch switch-primary switch-sm mt-0.5" />
                <span><span class="font-medium">{{ $t('Include internal zones') }}</span><span class="text-base-content/60 block text-xs">{{ $t('Not recommended on public APIs.') }}</span></span>
              </label>
              <label class="flex cursor-pointer items-start gap-3 text-sm">
                <input v-model="form.include_reverse" type="checkbox" class="switch switch-primary switch-sm mt-0.5" />
                <span><span class="font-medium">{{ $t('Include reverse zones') }}</span><span class="text-base-content/60 block text-xs">{{ $t('Exposes the address blocks in use.') }}</span></span>
              </label>
            </fieldset>
          </template>

          <template v-else>
            <fieldset>
              <legend class="mb-2 text-sm font-semibold">{{ $t('Authentication') }}</legend>
              <div class="grid gap-2 sm:grid-cols-3">
                <label v-for="a in auths" :key="a" class="border-base-300 has-[:checked]:border-primary has-[:checked]:bg-primary/5 flex cursor-pointer flex-col gap-1 rounded-lg border p-3 text-sm">
                  <span class="flex items-center gap-2 font-medium"><input v-model="form.auth" type="radio" :value="a" class="radio radio-primary radio-sm" /> {{ $t(authLabels[a]?.[0] ?? a) }}</span>
                  <span class="text-base-content/60 text-xs">{{ $t(authLabels[a]?.[1] ?? '') }}</span>
                </label>
              </div>
              <p v-if="form.errors.auth" class="text-error mt-1 text-xs" role="alert">{{ form.errors.auth }}</p>
            </fieldset>
            <div class="grid gap-3 sm:grid-cols-3">
              <FormField id="api-rpm" :label="$t('Requests per minute')" :error="form.errors.rpm">
                <input id="api-rpm" v-model.number="form.rpm" type="number" min="1" max="100000" class="input w-full font-mono" />
              </FormField>
              <FormField id="api-quota" :label="$t('Daily quota (0 = off)')" :error="form.errors.daily_quota">
                <input id="api-quota" v-model.number="form.daily_quota" type="number" min="0" max="100000000" class="input w-full font-mono" />
              </FormField>
              <FormField id="api-ttl" :label="$t('Response cache (s)')" :error="form.errors.cache_ttl">
                <input id="api-ttl" v-model.number="form.cache_ttl" type="number" min="0" max="86400" class="input w-full font-mono" />
              </FormField>
            </div>
            <FormField id="api-cors" :label="$t('Allowed CORS origins')" :error="form.errors.cors">
              <input id="api-cors" v-model="form.cors" class="input w-full font-mono text-sm" maxlength="1000" placeholder="https://www.example.com" spellcheck="false" />
            </FormField>
            <label class="flex cursor-pointer items-start gap-3 text-sm">
              <input v-model="form.published" type="checkbox" class="switch switch-primary switch-sm mt-0.5" />
              <span><span class="font-medium">{{ $t('Publish the API') }}</span><span class="text-base-content/60 block text-xs">{{ $t('Off, it stays a draft and answers 404.') }}</span></span>
            </label>
            <label class="flex cursor-pointer items-start gap-3 text-sm">
              <input v-model="form.log_calls" type="checkbox" class="switch switch-primary switch-sm mt-0.5" />
              <span><span class="font-medium">{{ $t('Log calls') }}</span><span class="text-base-content/60 block text-xs">{{ $t('Each call goes to the access log.') }}</span></span>
            </label>
          </template>

          <div class="flex flex-wrap justify-end gap-2 pt-2">
            <button v-if="editing" type="button" class="btn btn-text btn-sm text-error mr-auto" @click="remove(editing)"><Trash2 class="size-4" :stroke-width="1.5" /> {{ $t('Delete') }}</button>
            <button v-if="step > 0" type="button" class="btn btn-soft btn-sm" @click="(stepMessage = null), step--">{{ $t('Back') }}</button>
            <button v-if="step < API_STEPS.length - 1" type="button" class="btn btn-soft btn-sm" @click="next">{{ $t('Next') }}</button>
            <!-- Editing saves from any step; a new API saves from the last one. -->
            <button v-if="editing || step === API_STEPS.length - 1" type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">
              {{ editing ? $t('Save API') : $t('Create API') }}
            </button>
          </div>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
