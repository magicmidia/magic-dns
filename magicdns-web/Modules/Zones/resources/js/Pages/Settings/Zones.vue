<script setup lang="ts">
import { Head, router, useForm } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { Pencil, Plus, Save, Trash2, X } from 'lucide-vue-next';
import { ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import SettingsTabs from '@/Components/SettingsTabs.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import { hasPriority } from '../../recordValidation';
import { destinationErrors, parseDestinations } from '../../zoneTypes';

type ZoneClass = 'external' | 'internal' | 'reverse';

interface TemplateRecord {
    name: string;
    type: string;
    content: string;
    ttl?: number | null;
    priority?: number | null;
}

interface TemplateRow {
    id: string;
    name: string;
    description: string | null;
    records: TemplateRecord[];
    usage: number;
}

const props = defineProps<{
    settings: {
        default_ttl: number;
        soa_refresh: number;
        soa_retry: number;
        soa_expire: number;
        soa_minimum: number;
        soa_admin_email: string;
        ns_ttl: number;
        serial_format: 'date' | 'epoch' | 'increment';
        default_ns: Partial<Record<ZoneClass, string[]>>;
        validate_targets: boolean;
        validate_cname_apex: boolean;
        warn_low_ttl: boolean;
        two_step_publish: boolean;
        require_approval: boolean;
    };
    templates: TemplateRow[];
    recordTypes: string[];
    zoneClasses: ZoneClass[];
}>();

const options = { preserveScroll: true };
const classLabels: Record<ZoneClass, string> = { external: 'External', internal: 'Internal', reverse: 'Reverse' };
const serialFormats = [
    { value: 'date', label: 'Date (YYYYMMDDnn)' },
    { value: 'epoch', label: 'Unix time' },
    { value: 'increment', label: 'Increment' },
];
const timers = [
    { key: 'soa_refresh', label: 'Refresh' },
    { key: 'soa_retry', label: 'Retry' },
    { key: 'soa_expire', label: 'Expire' },
    { key: 'soa_minimum', label: 'Minimum (negative TTL)' },
] as const;
const checks = [
    { key: 'validate_targets', label: 'Check that CNAME/MX/NS targets resolve' },
    { key: 'validate_cname_apex', label: 'Refuse a CNAME at the zone apex' },
    { key: 'warn_low_ttl', label: 'Warn about TTLs below 60 s' },
    { key: 'two_step_publish', label: 'Two-step publication for new zones (draft, then publish)' },
    { key: 'require_approval', label: 'Critical zones need a second user to approve' },
] as const;

const { default_ns, ...rest } = props.settings;
const form = useForm({
    ...rest,
    soa_admin_email: rest.soa_admin_email ?? '',
    default_ns: Object.fromEntries(props.zoneClasses.map((c) => [c, (default_ns?.[c] ?? []).join('\n')])) as Record<ZoneClass, string>,
});
const save = () =>
    form
        .transform((d) => ({
            ...d,
            soa_admin_email: d.soa_admin_email || null,
            default_ns: Object.fromEntries(props.zoneClasses.map((c) => [c, parseDestinations(d.default_ns[c] ?? '')])),
        }))
        .put('/settings/zone-defaults', options);

// Record templates (C26): `{zone}` in names/contents is the zone the template is applied to.
const dialog = ref<HTMLDialogElement | null>(null);
const editing = ref<TemplateRow | null>(null);
const blankRecord = (): TemplateRecord => ({ name: '@', type: 'A', content: '', ttl: null, priority: null });
const template = useForm({ name: '', description: '', records: [] as TemplateRecord[] });
const openTemplate = (row: TemplateRow | null) => {
    editing.value = row;
    template.defaults({
        name: row?.name ?? '',
        description: row?.description ?? '',
        records: row ? row.records.map((r) => ({ ttl: null, priority: null, ...r })) : [blankRecord()],
    });
    template.reset();
    template.clearErrors();
    dialog.value?.showModal();
};
const saveTemplate = () => {
    const done = { ...options, onSuccess: () => dialog.value?.close() };
    const t = template.transform((d) => ({
        ...d,
        description: d.description || null,
        records: d.records.map((r) => ({ ...r, ttl: r.ttl === null || (r.ttl as unknown) === '' ? null : r.ttl, priority: hasPriority(r.type) ? r.priority : null })),
    }));
    if (editing.value) t.put(`/settings/record-templates/${editing.value.id}`, done);
    else t.post('/settings/record-templates', done);
};
const removeTemplate = (row: TemplateRow) => {
    const question = row.usage
        ? trans('Delete template :name? :count zones were created from it (their records stay).', { name: row.name, count: String(row.usage) })
        : trans('Delete template :name?', { name: row.name });
    if (confirm(question)) router.delete(`/settings/record-templates/${row.id}`, options);
};
const recordError = (i: number) =>
    (['name', 'type', 'content', 'ttl', 'priority'] as const).map((f) => (template.errors as Record<string, string | undefined>)[`records.${i}.${f}`]).find(Boolean);
</script>

<template>
  <Head :title="$t('Zones & SOA')" />
  <AppLayout :title="$t('Settings')">
    <SettingsTabs />

    <form class="space-y-4" @submit.prevent="save">
      <div class="grid gap-4 xl:grid-cols-2">
        <section class="card border-base-300 border" aria-labelledby="soa-title">
          <div class="card-body gap-3">
            <div>
              <h2 id="soa-title" class="font-semibold">{{ $t('Default SOA') }}</h2>
              <p class="text-base-content/60 text-sm">{{ $t('Applied to new native zones; existing zones keep their own SOA.') }}</p>
            </div>
            <div class="grid gap-3 sm:grid-cols-2">
              <FormField v-for="t in timers" :id="`zs-${t.key}`" :key="t.key" :label="`${$t(t.label)} (s)`" :error="form.errors[t.key]">
                <input :id="`zs-${t.key}`" v-model.number="form[t.key]" type="number" min="0" class="input w-full font-mono" :class="{ 'is-invalid': form.errors[t.key] }" required />
              </FormField>
              <FormField id="zs-ttl" :label="$t('Default TTL (s)')" :error="form.errors.default_ttl">
                <input id="zs-ttl" v-model.number="form.default_ttl" type="number" min="0" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.default_ttl }" required />
              </FormField>
              <FormField id="zs-ns-ttl" :label="$t('NS record TTL (s)')" :error="form.errors.ns_ttl">
                <input id="zs-ns-ttl" v-model.number="form.ns_ttl" type="number" min="0" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.ns_ttl }" required />
              </FormField>
              <FormField id="zs-email" :label="$t('SOA contact (e-mail)')" :error="form.errors.soa_admin_email">
                <input id="zs-email" v-model="form.soa_admin_email" type="email" class="input w-full" placeholder="hostmaster@example.com" />
              </FormField>
              <FormField id="zs-serial" :label="$t('Serial format')" :error="form.errors.serial_format">
                <select id="zs-serial" v-model="form.serial_format" class="select w-full">
                  <option v-for="f in serialFormats" :key="f.value" :value="f.value">{{ $t(f.label) }}</option>
                </select>
              </FormField>
            </div>
          </div>
        </section>

        <section class="card border-base-300 border" aria-labelledby="ns-title">
          <div class="card-body gap-3">
            <div>
              <h2 id="ns-title" class="font-semibold">{{ $t('Default name servers') }}</h2>
              <p class="text-base-content/60 text-sm">{{ $t('NS records added to new zones of each class, one name per line.') }}</p>
            </div>
            <FormField v-for="c in zoneClasses" :id="`zs-ns-${c}`" :key="c" :label="$t(classLabels[c])">
              <textarea :id="`zs-ns-${c}`" v-model="form.default_ns[c]" rows="2" class="textarea w-full font-mono text-sm" placeholder="ns1.example.com." spellcheck="false" />
              <p v-for="m in destinationErrors(form.errors, `default_ns.${c}`)" :key="m" class="text-error mt-1 text-xs" role="alert">{{ m }}</p>
            </FormField>
          </div>
        </section>
      </div>

      <section class="card border-base-300 border" aria-labelledby="checks-title">
        <div class="card-body gap-3">
          <h2 id="checks-title" class="font-semibold">{{ $t('Validation before publishing') }}</h2>
          <div class="grid gap-2 md:grid-cols-2">
            <label v-for="c in checks" :key="c.key" class="flex cursor-pointer items-center gap-3 text-sm">
              <input v-model="form[c.key]" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t(c.label) }}
            </label>
          </div>
          <div class="flex justify-end">
            <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing || !form.isDirty">
              <Save class="size-4" :stroke-width="1.5" /> {{ $t('Save') }}
            </button>
          </div>
        </div>
      </section>
    </form>

    <section class="card border-base-300 mt-4 border" aria-labelledby="tpl-title">
      <div class="card-body gap-3">
        <div class="flex flex-wrap items-start gap-2">
          <div class="flex-1">
            <h2 id="tpl-title" class="font-semibold">{{ $t('Record templates') }}</h2>
            <p class="text-base-content/60 text-sm">{{ $t('Records copied into a new zone created from the template. Use {zone} for the zone name.') }}</p>
          </div>
          <button type="button" class="btn btn-soft btn-sm" @click="openTemplate(null)"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('New template') }}</button>
        </div>
        <div class="overflow-x-auto">
          <table class="table table-sm">
            <thead>
              <tr>
                <th>{{ $t('Name') }}</th>
                <th>{{ $t('Description') }}</th>
                <th>{{ $t('Records') }}</th>
                <th>{{ $t('Zones') }}</th>
                <th><span class="sr-only">{{ $t('Actions') }}</span></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="t in templates" :key="t.id" class="hover">
                <td class="font-medium">{{ t.name }}</td>
                <td class="text-base-content/70 max-w-md truncate text-sm">{{ t.description ?? '—' }}</td>
                <td class="font-mono text-sm" :title="t.records.map((r) => `${r.name} ${r.type} ${r.content}`).join('\n')">{{ t.records.length }}</td>
                <td class="font-mono text-sm">{{ t.usage }}</td>
                <td class="whitespace-nowrap text-right">
                  <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit :name', { name: t.name })" @click="openTemplate(t)"><Pencil class="size-4" :stroke-width="1.5" /></button>
                  <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete :name', { name: t.name })" @click="removeTemplate(t)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
                </td>
              </tr>
              <tr v-if="!templates.length">
                <td colspan="5" class="text-base-content/60 py-6 text-center">{{ $t('No record templates yet.') }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-4xl rounded-[13px] p-0 backdrop:bg-black/40" aria-labelledby="tpl-dialog-title">
      <form class="max-h-[85vh] space-y-3 overflow-y-auto p-5" @submit.prevent="saveTemplate">
        <h2 id="tpl-dialog-title" class="text-lg font-semibold">{{ editing ? $t('Edit template') : $t('New template') }}</h2>
        <div class="grid gap-3 sm:grid-cols-2">
          <FormField id="tpl-name" :label="$t('Name')" :error="template.errors.name">
            <input id="tpl-name" v-model="template.name" class="input w-full" maxlength="120" required />
          </FormField>
          <FormField id="tpl-desc" :label="$t('Description')" :error="template.errors.description">
            <input id="tpl-desc" v-model="template.description" class="input w-full" maxlength="500" />
          </FormField>
        </div>
        <fieldset class="space-y-2">
          <legend class="label-text mb-1 text-sm">{{ $t('Records') }}</legend>
          <div v-for="(r, i) in template.records" :key="i" class="space-y-1">
            <div class="flex flex-wrap items-center gap-2">
              <input v-model="r.name" class="input input-sm w-32 font-mono" :aria-label="$t('Name of record :n', { n: String(i + 1) })" placeholder="@" required />
              <select v-model="r.type" class="select select-sm w-28" :aria-label="$t('Type of record :n', { n: String(i + 1) })">
                <option v-for="t in recordTypes" :key="t" :value="t">{{ t }}</option>
              </select>
              <input v-if="hasPriority(r.type)" v-model.number="r.priority" type="number" min="0" max="65535" class="input input-sm w-20 font-mono" :placeholder="$t('Priority')" :aria-label="$t('Priority of record :n', { n: String(i + 1) })" required />
              <input v-model="r.content" class="input input-sm min-w-48 flex-1 font-mono" :aria-label="$t('Content of record :n', { n: String(i + 1) })" :placeholder="$t('Content')" required />
              <input v-model.number="r.ttl" type="number" min="0" class="input input-sm w-24 font-mono" :placeholder="$t('TTL (default)')" :aria-label="$t('TTL of record :n', { n: String(i + 1) })" />
              <button type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Remove record :n', { n: String(i + 1) })" @click="template.records.splice(i, 1)"><X class="size-4" :stroke-width="1.5" /></button>
            </div>
            <p v-if="recordError(i)" class="text-error text-xs" role="alert">{{ recordError(i) }}</p>
          </div>
          <p v-if="!template.records.length" class="text-base-content/60 text-sm">{{ $t('No records in this template.') }}</p>
          <p v-if="template.errors.records" class="text-error text-xs" role="alert">{{ template.errors.records }}</p>
          <button type="button" class="btn btn-text btn-sm" @click="template.records.push(blankRecord())"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('Add record') }}</button>
        </fieldset>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="template.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
