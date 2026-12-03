<script setup lang="ts">
import { Head, Link, router, useForm } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { Pencil, Plus, Settings2, Trash2, TriangleAlert } from 'lucide-vue-next';
import { computed, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import { nodeSection } from '@/composables/nodeConfig';
import AppLayout from '@/Layouts/AppLayout.vue';
import FilteringTabs from '../Components/FilteringTabs.vue';

interface Rewrite {
    id: string;
    domain: string;
    answer: string;
    policy_id: string | null;
    node_ids: string[];
    enabled: boolean;
    comment: string | null;
}

interface Upstream {
    target: string;
    protocol: string;
    spki_pin: string | null;
    strict: boolean;
    down_on: string[];
    latency_ms: number | null;
}

const props = defineProps<{
    /** 24 h totals of the query logs. */
    kpis: { total: number; blocked: number; rewrite: number; errors: number; clients: number; [key: string]: number };
    topClients: { client_ip: string; count: number; nxdomain: number }[];
    blocklists: { id: string; name: string; enabled: boolean; rules_count: number; last_fetched_at: string | null; last_error: string | null }[];
    rewrites: Rewrite[];
    policies: { id: string; name: string }[];
    nodes: { id: string; name: string }[];
    /** Global `recursion` node-config section (C6); null = not set globally. */
    recursion: Record<string, unknown> | null;
    upstreams: Upstream[];
    can: { manage: boolean; configure: boolean };
}>();

const options = { preserveScroll: true };
const number = (n: number) => n.toLocaleString();
const kpiCards = computed(() => [
    { label: 'Queries', value: props.kpis.total },
    { label: 'Blocked', value: props.kpis.blocked },
    { label: 'Rewritten', value: props.kpis.rewrite },
    { label: 'Clients', value: props.kpis.clients },
]);
const policyName = (id: string | null) => (id ? (props.policies.find((p) => p.id === id)?.name ?? '—') : trans('Everyone'));
const nodeNames = (ids: string[]) => (ids.length ? ids.map((id) => props.nodes.find((n) => n.id === id)?.name ?? id).join(', ') : trans('All servers'));

// Rewrites CRUD (C40).
const dialog = ref<HTMLDialogElement | null>(null);
const editing = ref<Rewrite | null>(null);
const blank = { domain: '', answer: '', policy_id: '', node_ids: [] as string[], enabled: true, comment: '' };
const form = useForm({ ...blank });
const openForm = (row: Rewrite | null) => {
    editing.value = row;
    form.defaults(row ? { domain: row.domain, answer: row.answer, policy_id: row.policy_id ?? '', node_ids: [...row.node_ids], enabled: row.enabled, comment: row.comment ?? '' } : { ...blank, node_ids: [] });
    form.reset();
    form.clearErrors();
    dialog.value?.showModal();
};
const save = () => {
    const done = { ...options, onSuccess: () => dialog.value?.close() };
    form.transform((d) => ({ ...d, policy_id: d.policy_id || null, comment: d.comment || null }));
    if (editing.value) form.put(`/filtering/rewrites/${editing.value.id}`, done);
    else form.post('/filtering/rewrites', done);
};
const toggleRewrite = (row: Rewrite) => router.put(`/filtering/rewrites/${row.id}`, { ...row, enabled: !row.enabled }, options);
const removeRewrite = (row: Rewrite) => {
    if (confirm(trans('Delete rewrite :domain?', { domain: row.domain }))) router.delete(`/filtering/rewrites/${row.id}`, options);
};

// Recursion switches: the whole global section goes back (C6), errors as `config.<field>`.
const recursion = useForm({ scope: 'global', config: nodeSection('recursion', props.recursion) });
const recursionError = computed(() => Object.values(recursion.errors)[0]);
const setSwitch = (field: 'dnssec_validation' | 'serve_stale', value: boolean) => {
    recursion.config[field] = value;
    recursion.put('/settings/node-config/recursion', { ...options, onError: () => (recursion.config[field] = !value) });
};
const toggleBlocklist = (id: string, enabled: boolean) => router.put(`/filtering/blocklists/${id}/enabled`, { enabled }, options);
const protocolLabels: Record<string, string> = { udp: 'UDP/TCP', dot: 'DoT', doh: 'DoH', doh3: 'DoH/3', doq: 'DoQ' };
</script>

<template>
  <Head :title="$t('Internal DNS')" />
  <AppLayout :title="$t('Filtering')">
    <div class="mb-4"><FilteringTabs current="internal-dns" /></div>

    <section class="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4" :aria-label="$t('Last 24 hours')">
      <div v-for="k in kpiCards" :key="k.label" class="card border-base-300 border p-4">
        <p class="text-base-content/60 text-xs">{{ $t(k.label) }} · 24 h</p>
        <p class="font-mono text-2xl font-semibold">{{ number(k.value) }}</p>
      </div>
    </section>

    <div class="grid gap-4 lg:grid-cols-[1fr_22rem]">
      <div class="space-y-4">
        <section class="card border-base-300 overflow-hidden border">
          <div class="flex items-center gap-2 p-3">
            <h2 class="text-sm font-semibold">{{ $t('Rewrites') }}</h2>
            <button v-if="can.manage" class="btn btn-primary btn-sm ml-auto" @click="openForm(null)">
              <Plus class="size-4" :stroke-width="1.5" /> {{ $t('New rewrite') }}
            </button>
          </div>
          <div class="overflow-x-auto">
            <table class="table table-sm">
              <thead>
                <tr>
                  <th>{{ $t('Active') }}</th>
                  <th>{{ $t('Domain') }}</th>
                  <th>{{ $t('Answer') }}</th>
                  <th>{{ $t('Servers') }}</th>
                  <th>{{ $t('Client group') }}</th>
                  <th v-if="can.manage"><span class="sr-only">{{ $t('Actions') }}</span></th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="r in rewrites" :key="r.id" class="hover">
                  <td>
                    <input
                      type="checkbox"
                      class="switch switch-primary switch-sm"
                      :checked="r.enabled"
                      :disabled="!can.manage"
                      :aria-label="$t('Enable :name', { name: r.domain })"
                      @change="toggleRewrite(r)"
                    />
                  </td>
                  <td class="font-mono text-sm">
                    {{ r.domain }}
                    <span v-if="r.comment" class="text-base-content/60 block font-sans text-xs">{{ r.comment }}</span>
                  </td>
                  <td class="font-mono text-sm">{{ r.answer }}</td>
                  <td class="text-sm">{{ nodeNames(r.node_ids) }}</td>
                  <td class="text-sm">{{ policyName(r.policy_id) }}</td>
                  <td v-if="can.manage" class="whitespace-nowrap text-right">
                    <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="openForm(r)"><Pencil class="size-4" :stroke-width="1.5" /></button>
                    <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" @click="removeRewrite(r)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
                  </td>
                </tr>
                <tr v-if="!rewrites.length">
                  <td :colspan="can.manage ? 6 : 5" class="text-base-content/60 py-8 text-center">{{ $t('No rewrites yet.') }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <section class="card border-base-300 overflow-hidden border">
          <div class="flex items-center gap-2 p-3">
            <h2 class="text-sm font-semibold">{{ $t('Upstreams') }}</h2>
            <Link v-if="can.configure" href="/settings/resolution" class="btn btn-text btn-sm ml-auto">
              <Settings2 class="size-4" :stroke-width="1.5" /> {{ $t('Edit') }}
            </Link>
          </div>
          <div class="overflow-x-auto">
            <table class="table table-sm">
              <thead>
                <tr>
                  <th>{{ $t('Target') }}</th>
                  <th>{{ $t('Protocol') }}</th>
                  <th>{{ $t('SPKI pin') }}</th>
                  <th>{{ $t('Latency') }}</th>
                  <th>{{ $t('Status') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="u in upstreams" :key="u.target">
                  <td class="break-all font-mono text-sm">{{ u.target }}</td>
                  <td>
                    <span class="badge badge-soft badge-sm">{{ protocolLabels[u.protocol] ?? u.protocol }}</span>
                    <span v-if="u.strict && u.protocol !== 'udp'" class="badge badge-soft badge-info badge-sm ml-1">{{ $t('Strict') }}</span>
                  </td>
                  <td class="max-w-40 truncate font-mono text-xs" :title="u.spki_pin ?? undefined">{{ u.spki_pin || '—' }}</td>
                  <td class="font-mono text-xs">{{ u.latency_ms === null ? '—' : `${u.latency_ms} ms` }}</td>
                  <td>
                    <span v-if="u.down_on.length" class="text-error flex items-center gap-1 text-xs">
                      <TriangleAlert class="size-4 shrink-0" :stroke-width="1.5" /> {{ $t('Down on :nodes', { nodes: u.down_on.join(', ') }) }}
                    </span>
                    <span v-else class="badge badge-soft badge-success badge-sm">{{ $t('OK') }}</span>
                  </td>
                </tr>
                <tr v-if="!upstreams.length">
                  <td colspan="5" class="text-base-content/60 py-6 text-center text-sm">{{ $t('No upstreams set globally: nodes resolve iteratively or use their local configuration.') }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <aside class="space-y-4">
        <section class="card border-base-300 border p-4">
          <h2 class="mb-3 text-sm font-semibold">{{ $t('Resolution') }}</h2>
          <label class="flex items-center justify-between gap-3 py-1 text-sm">
            {{ $t('Validate DNSSEC') }}
            <input
              type="checkbox"
              class="switch switch-primary switch-sm"
              :checked="!!recursion.config.dnssec_validation"
              :disabled="!can.configure || recursion.processing"
              @change="setSwitch('dnssec_validation', ($event.target as HTMLInputElement).checked)"
            />
          </label>
          <label class="flex items-center justify-between gap-3 py-1 text-sm">
            {{ $t('Optimistic cache (serve stale)') }}
            <input
              type="checkbox"
              class="switch switch-primary switch-sm"
              :checked="!!recursion.config.serve_stale"
              :disabled="!can.configure || recursion.processing"
              @change="setSwitch('serve_stale', ($event.target as HTMLInputElement).checked)"
            />
          </label>
          <p v-if="recursionError" class="text-error mt-1 text-xs" role="alert">{{ recursionError }}</p>
          <p v-else-if="!props.recursion" class="text-base-content/60 mt-1 text-xs">{{ $t('Not set globally: nodes use their local configuration until saved here.') }}</p>
        </section>

        <section class="card border-base-300 border p-4">
          <div class="mb-2 flex items-center gap-2">
            <h2 class="text-sm font-semibold">{{ $t('Blocklists') }}</h2>
            <Link href="/filtering/blocklists" class="link link-hover ml-auto text-xs">{{ $t('Manage') }}</Link>
          </div>
          <p class="text-base-content/60 text-xs">{{ $t('Blocklists and RPZ zones apply to the internal clients through the filtering policies.') }}</p>
          <ul v-if="blocklists.length" class="divide-base-300 mt-2 divide-y text-sm">
            <li v-for="b in blocklists" :key="b.id" class="flex items-center gap-2 py-1.5">
              <div class="min-w-0 flex-1">
                <p class="truncate">{{ b.name }}</p>
                <p class="text-base-content/60 text-xs">
                  <span class="font-mono">{{ number(b.rules_count) }}</span> {{ $t('entries') }} · {{ b.last_fetched_at ? new Date(b.last_fetched_at).toLocaleString() : $t('never updated') }}
                  <span v-if="b.last_error" class="text-error" :title="b.last_error"> · {{ $t('Error') }}</span>
                </p>
              </div>
              <input
                type="checkbox"
                class="switch switch-primary switch-sm"
                :checked="b.enabled"
                :disabled="!can.manage"
                :aria-label="$t('Enable :name', { name: b.name })"
                @change="toggleBlocklist(b.id, ($event.target as HTMLInputElement).checked)"
              />
            </li>
          </ul>
          <p v-else class="text-base-content/60 mt-2 text-sm">{{ $t('No blocklists yet.') }}</p>
        </section>

        <section class="card border-base-300 border p-4">
          <h2 class="mb-2 text-sm font-semibold">{{ $t('Top clients') }} · 24 h</h2>
          <ul v-if="topClients.length" class="divide-base-300 divide-y text-sm">
            <li v-for="c in topClients" :key="c.client_ip" class="flex items-center gap-2 py-1.5">
              <span class="min-w-0 flex-1 truncate font-mono">{{ c.client_ip }}</span>
              <span class="font-mono">{{ number(c.count) }}</span>
              <span v-if="c.nxdomain" class="text-base-content/60 font-mono text-xs" :title="$t('NXDOMAIN answers')">{{ number(c.nxdomain) }} NX</span>
            </li>
          </ul>
          <p v-else class="text-base-content/60 text-sm">{{ $t('No queries in the last 24 hours.') }}</p>
        </section>
      </aside>
    </div>

    <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-md rounded-[13px] p-0 backdrop:bg-black/40">
      <form class="max-h-[85vh] space-y-3 overflow-y-auto p-5" @submit.prevent="save">
        <h2 class="text-lg font-semibold">{{ editing ? $t('Edit rewrite') : $t('New rewrite') }}</h2>
        <FormField id="rw-domain" :label="$t('Domain')" :error="form.errors.domain">
          <input id="rw-domain" v-model="form.domain" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.domain }" placeholder="intranet.example or *.lab.example" required maxlength="253" />
        </FormField>
        <FormField id="rw-answer" :label="$t('Answer (IP or host name)')" :error="form.errors.answer">
          <input id="rw-answer" v-model="form.answer" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.answer }" placeholder="192.0.2.10" required maxlength="253" />
        </FormField>
        <FormField id="rw-policy" :label="$t('Client group')" :error="form.errors.policy_id">
          <select id="rw-policy" v-model="form.policy_id" class="select w-full">
            <option value="">{{ $t('Everyone') }}</option>
            <option v-for="p in policies" :key="p.id" :value="p.id">{{ p.name }}</option>
          </select>
        </FormField>
        <fieldset v-if="nodes.length">
          <legend class="label-text mb-1 text-sm">{{ $t('Servers') }}</legend>
          <div class="flex max-h-40 flex-col gap-1 overflow-y-auto">
            <label v-for="n in nodes" :key="n.id" class="flex cursor-pointer items-center gap-2 text-sm">
              <input v-model="form.node_ids" type="checkbox" class="checkbox checkbox-sm" :value="n.id" /> <span class="font-mono">{{ n.name }}</span>
            </label>
          </div>
          <p class="text-base-content/60 mt-1 text-xs">{{ $t('None selected = every server.') }}</p>
          <p v-if="form.errors.node_ids" class="text-error text-xs" role="alert">{{ form.errors.node_ids }}</p>
        </fieldset>
        <FormField id="rw-comment" :label="$t('Comment')" :error="form.errors.comment">
          <input id="rw-comment" v-model="form.comment" class="input w-full" maxlength="255" />
        </FormField>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="form.enabled" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Active') }}
        </label>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
