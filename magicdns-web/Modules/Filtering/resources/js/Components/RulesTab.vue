<script setup lang="ts">
import { router, useForm } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { FlaskConical, Pencil, Plus, Trash2 } from 'lucide-vue-next';
import { computed, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import { blocklistActionLabels, blockModeLabels, type PolicyRow, type RuleRow, type Simulation } from '../filteringTypes';

const props = defineProps<{ rules: RuleRow[]; policies: PolicyRow[]; canManage: boolean }>();

const options = { preserveScroll: true };
const scopeFilter = ref<string>('all');
const policyName = (id: string | null) => (id === null ? trans('Global') : (props.policies.find((p) => p.id === id)?.name ?? id));
const visibleRules = computed(() =>
    props.rules.filter((r) => scopeFilter.value === 'all' || (scopeFilter.value === 'global' ? r.policy_id === null : r.policy_id === scopeFilter.value)),
);

const placeholders = { exact: 'ads.example.com', wildcard: '*.example.com', regex: '^ads[0-9]*\\.' } as const;
const editing = ref<RuleRow | null>(null);
const form = useForm({ policy_id: '', action: 'deny', match_type: 'exact' as RuleRow['match_type'], pattern: '', comment: '', enabled: true });
const edit = (rule: RuleRow) => {
    editing.value = rule;
    form.defaults({ policy_id: rule.policy_id ?? '', action: rule.action, match_type: rule.match_type, pattern: rule.pattern, comment: rule.comment ?? '', enabled: rule.enabled });
    form.reset();
    form.clearErrors();
};
const cancelEdit = () => {
    editing.value = null;
    form.defaults({ policy_id: '', action: 'deny', match_type: 'exact', pattern: '', comment: '', enabled: true });
    form.reset();
    form.clearErrors();
};
const save = () => {
    form.transform((d) => ({ ...d, policy_id: d.policy_id || null, comment: d.comment || null }));
    const done = { ...options, onSuccess: cancelEdit };
    if (editing.value) form.put(`/filtering/rules/${editing.value.id}`, done);
    else form.post('/filtering/rules', done);
};
const toggle = (rule: RuleRow) => router.put(`/filtering/rules/${rule.id}`, { ...rule, enabled: !rule.enabled }, options);
const remove = (rule: RuleRow) => {
    if (confirm(trans('Delete rule :pattern?', { pattern: rule.pattern }))) router.delete(`/filtering/rules/${rule.id}`, options);
};

const testForm = useForm({ domain: '', client: '', mac: '', client_id: '' });
const result = ref<Simulation | null>(null);
const runTest = () =>
    testForm
        .transform((d) => ({ ...d, mac: d.mac || null, client_id: d.client_id || null }))
        .post('/filtering/test', {
            ...options,
            onFlash: (flash) => (result.value = (flash.simulation as Simulation | undefined) ?? null),
        });
const actionBadge: Record<Simulation['action'], string> = { pass: 'badge-success', block: 'badge-error', rewrite: 'badge-info' };
const sourceLabels: Record<Simulation['source']['kind'], string> = { rule: 'Rule', blocklist: 'Blocklist', rewrite: 'Safe Search rewrite', none: 'Nothing matched' };
</script>

<template>
  <div class="grid gap-4 lg:grid-cols-3">
    <div class="space-y-4 lg:col-span-2">
      <form v-if="canManage" class="card border-base-300 space-y-3 border p-4" @submit.prevent="save">
        <h2 class="text-sm font-semibold">{{ editing ? $t('Edit rule') : $t('New rule') }}</h2>
        <div class="grid gap-3 sm:grid-cols-3">
          <FormField id="rule-scope" :label="$t('Scope')" :error="form.errors.policy_id">
            <select id="rule-scope" v-model="form.policy_id" class="select w-full">
              <option value="">{{ $t('Global') }}</option>
              <option v-for="p in policies" :key="p.id" :value="p.id">{{ p.name }}</option>
            </select>
          </FormField>
          <FormField id="rule-action" :label="$t('Action')" :error="form.errors.action">
            <select id="rule-action" v-model="form.action" class="select w-full">
              <option value="deny">{{ $t('Deny') }}</option>
              <option value="allow">{{ $t('Allow') }}</option>
            </select>
          </FormField>
          <FormField id="rule-type" :label="$t('Match')" :error="form.errors.match_type">
            <select id="rule-type" v-model="form.match_type" class="select w-full">
              <option value="exact">{{ $t('Exact') }}</option>
              <option value="wildcard">{{ $t('Wildcard') }}</option>
              <option value="regex">Regex</option>
            </select>
          </FormField>
        </div>
        <FormField id="rule-pattern" :label="$t('Pattern')" :error="form.errors.pattern">
          <input id="rule-pattern" v-model="form.pattern" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.pattern }" :placeholder="placeholders[form.match_type]" required maxlength="512" />
        </FormField>
        <p class="text-base-content/60 text-xs">
          {{ form.match_type === 'wildcard'
            ? $t('example.com matches the domain and its subdomains; *.example.com only subdomains.')
            : form.match_type === 'regex'
              ? $t('Applied to the whole name without trailing dot. No lookaround or backreferences.')
              : $t('Matches only this exact name.') }}
        </p>
        <FormField id="rule-comment" :label="$t('Comment (optional)')" :error="form.errors.comment">
          <input id="rule-comment" v-model="form.comment" class="input w-full" maxlength="255" />
        </FormField>
        <div class="flex justify-end gap-2">
          <button v-if="editing" type="button" class="btn btn-text btn-sm" @click="cancelEdit">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">
            <Plus v-if="!editing" class="size-4" :stroke-width="1.5" /> {{ editing ? $t('Save') : $t('Add rule') }}
          </button>
        </div>
      </form>

      <div class="card border-base-300 overflow-x-auto border">
        <div class="flex items-center gap-2 p-3">
          <select v-model="scopeFilter" class="select select-sm w-auto" :aria-label="$t('Filter by scope')">
            <option value="all">{{ $t('All scopes') }}</option>
            <option value="global">{{ $t('Global') }}</option>
            <option v-for="p in policies" :key="p.id" :value="p.id">{{ p.name }}</option>
          </select>
        </div>
        <table class="table">
          <thead>
            <tr>
              <th>{{ $t('Enabled') }}</th>
              <th>{{ $t('Scope') }}</th>
              <th>{{ $t('Action') }}</th>
              <th>{{ $t('Match') }}</th>
              <th>{{ $t('Pattern') }}</th>
              <th v-if="canManage"><span class="sr-only">{{ $t('Actions') }}</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="rule in visibleRules" :key="rule.id" class="hover" :class="{ 'opacity-60': !rule.enabled }">
              <td>
                <input type="checkbox" class="switch switch-primary switch-sm" :checked="rule.enabled" :disabled="!canManage" :aria-label="$t('Enable :name', { name: rule.pattern })" @change="toggle(rule)" />
              </td>
              <td class="text-sm">{{ policyName(rule.policy_id) }}</td>
              <td><span class="badge badge-soft badge-sm" :class="rule.action === 'allow' ? 'badge-success' : 'badge-error'">{{ $t(rule.action === 'allow' ? 'Allow' : 'Deny') }}</span></td>
              <td class="text-sm">{{ rule.match_type === 'regex' ? 'Regex' : $t(rule.match_type === 'exact' ? 'Exact' : 'Wildcard') }}</td>
              <td class="max-w-xs">
                <p class="truncate font-mono text-sm" :title="rule.pattern">{{ rule.pattern }}</p>
                <p v-if="rule.comment" class="text-base-content/60 truncate text-xs">{{ rule.comment }}</p>
              </td>
              <td v-if="canManage" class="whitespace-nowrap text-right">
                <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="edit(rule)"><Pencil class="size-4" :stroke-width="1.5" /></button>
                <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" @click="remove(rule)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
              </td>
            </tr>
            <tr v-if="!visibleRules.length">
              <td :colspan="canManage ? 6 : 5" class="text-base-content/60 py-8 text-center">{{ $t('No rules yet.') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <form class="card border-base-300 h-fit space-y-3 border p-4" @submit.prevent="runTest">
      <h2 class="flex items-center gap-2 text-sm font-semibold"><FlaskConical class="size-4" :stroke-width="1.5" /> {{ $t('Test domain') }}</h2>
      <FormField id="test-domain" :label="$t('Domain')" :error="testForm.errors.domain">
        <input id="test-domain" v-model="testForm.domain" class="input w-full font-mono" :class="{ 'is-invalid': testForm.errors.domain }" placeholder="ads.example.com" required maxlength="255" />
      </FormField>
      <FormField id="test-client" :label="$t('Client IP')" :error="testForm.errors.client">
        <input id="test-client" v-model="testForm.client" class="input w-full font-mono" :class="{ 'is-invalid': testForm.errors.client }" placeholder="192.168.10.20" required maxlength="64" />
      </FormField>
      <FormField id="test-mac" :label="$t('Client MAC (optional)')" :error="testForm.errors.mac">
        <input id="test-mac" v-model="testForm.mac" class="input w-full font-mono" :class="{ 'is-invalid': testForm.errors.mac }" placeholder="aa:bb:cc:dd:ee:ff" maxlength="32" />
      </FormField>
      <FormField id="test-client-id" :label="$t('Client ID (optional, DoH/DoT/DoQ)')" :error="testForm.errors.client_id">
        <input id="test-client-id" v-model="testForm.client_id" class="input w-full font-mono" :class="{ 'is-invalid': testForm.errors.client_id }" placeholder="kids-tablet" maxlength="63" />
      </FormField>
      <button type="submit" class="btn btn-primary btn-sm w-full" :disabled="testForm.processing">{{ $t('Test') }}</button>

      <dl v-if="result" class="border-base-300 grid grid-cols-3 gap-x-3 gap-y-2 border-t pt-3 text-sm" role="status">
        <dt class="text-base-content/60">{{ $t('Result') }}</dt>
        <dd class="col-span-2">
          <span class="badge badge-soft badge-sm" :class="actionBadge[result.action]">{{ $t(`filter.${result.action}`) }}</span>
          <span v-if="result.log_only" class="badge badge-soft badge-warning badge-sm ml-1" :title="$t('Log only list matched (would have been blocked)')">{{ $t('Log only') }}</span>
        </dd>
        <dt class="text-base-content/60">{{ $t('Policy') }}</dt>
        <dd class="col-span-2">{{ result.policy?.name ?? $t('None (global rules)') }}</dd>
        <dt class="text-base-content/60">{{ $t('Source') }}</dt>
        <dd class="col-span-2">
          {{ $t(sourceLabels[result.source.kind]) }}<template v-if="result.source.blocklist"> · {{ result.source.blocklist.name }}</template>
          <p v-if="result.source.detail" class="break-all font-mono text-xs">{{ result.source.detail }}</p>
        </dd>
        <template v-if="result.source.list_action">
          <dt class="text-base-content/60">{{ $t('List action') }}</dt>
          <dd class="col-span-2">{{ $t(blocklistActionLabels[result.source.list_action] ?? result.source.list_action) }}</dd>
        </template>
        <template v-if="result.block_mode">
          <dt class="text-base-content/60">{{ $t('Block mode') }}</dt>
          <dd class="col-span-2">{{ $t(blockModeLabels[result.block_mode] ?? result.block_mode) }}</dd>
        </template>
      </dl>
    </form>
  </div>
</template>
