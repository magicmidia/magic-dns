<script setup lang="ts">
import { Head, Link, router, useForm } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { ArrowLeft, Layers, Pencil, Plus, Save, Trash2, X } from 'lucide-vue-next';
import { computed, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import { destinationErrors, parseDestinations } from '../zoneTypes';

interface ViewRow {
    id: string;
    name: string;
    match_cidrs: string[];
    priority: number;
    zones_count: number;
    is_default: boolean;
    /** Q13 / C4: answer names missing from this view with the default view (on by default). */
    inherit_default: boolean;
}

defineProps<{ views: ViewRow[]; can: { manage: boolean } }>();

const editing = ref<ViewRow | null>(null);
const form = useForm({ name: '', cidrs: '', priority: 100, inherit_default: true });
const cidrErrors = computed(() => destinationErrors(form.errors, 'match_cidrs'));
const options = { preserveScroll: true };

const reset = () => {
    editing.value = null;
    form.reset();
    form.clearErrors();
};
const edit = (view: ViewRow) => {
    editing.value = view;
    Object.assign(form, { name: view.name, cidrs: view.match_cidrs.join('\n'), priority: view.priority, inherit_default: view.inherit_default });
    form.clearErrors();
};
const submit = () => {
    const request = form.transform(({ cidrs, ...data }) => ({ ...data, match_cidrs: parseDestinations(cidrs) }));
    if (editing.value) request.put(`/views/${editing.value.id}`, { ...options, onSuccess: reset });
    else request.post('/views', { ...options, onSuccess: reset });
};
const remove = (view: ViewRow) => {
    if (confirm(trans('Delete view :name?', { name: view.name }))) {
        router.delete(`/views/${view.id}`, { ...options, onError: (errors) => errors.view && alert(errors.view) });
    }
};
</script>

<template>
  <Head :title="$t('Views (split-horizon)')" />
  <AppLayout :title="$t('Views (split-horizon)')">
    <div class="mb-4 flex items-center gap-3">
      <Link href="/zones" class="btn btn-text btn-sm btn-square" :aria-label="$t('Back')"><ArrowLeft class="size-4" :stroke-width="1.5" /></Link>
      <p class="text-base-content/60 text-sm">
        {{ $t('Clients are matched against each view in order (priority, then name); the first CIDR match wins, otherwise "default". Names missing from a view are answered by "default", unless the view is isolated.') }}
      </p>
    </div>

    <div class="grid gap-4 lg:grid-cols-[1fr_22rem]">
      <div class="card border-base-300 overflow-x-auto border">
        <table class="table table-sm">
          <thead>
            <tr>
              <th>{{ $t('Order') }}</th>
              <th>{{ $t('Name') }}</th>
              <th>{{ $t('Client CIDRs') }}</th>
              <th>{{ $t('Zones') }}</th>
              <th v-if="can.manage" class="w-20" />
            </tr>
          </thead>
          <tbody>
            <tr v-for="(view, i) in views" :key="view.id">
              <td class="font-mono text-xs">{{ view.is_default ? '—' : `${i + 1} · ${view.priority}` }}</td>
              <td class="font-mono">
                <Layers class="text-base-content/50 inline size-4" :stroke-width="1.5" /> {{ view.name }}
                <span v-if="!view.is_default && !view.inherit_default" class="badge badge-soft badge-warning badge-xs ml-1 font-sans" :title="$t('Names missing from this view get NXDOMAIN instead of the default view’s answer.')">{{ $t('Isolated') }}</span>
              </td>
              <td class="max-w-xs break-all font-mono text-xs">{{ view.is_default ? $t('every other client') : view.match_cidrs.join(', ') }}</td>
              <td>
                <Link :href="`/zones?view=${view.id}`" class="link link-hover">{{ view.zones_count }}</Link>
              </td>
              <td v-if="can.manage" class="text-right">
                <template v-if="!view.is_default">
                  <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="edit(view)"><Pencil class="size-4" :stroke-width="1.5" /></button>
                  <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" :disabled="view.zones_count > 0" @click="remove(view)">
                    <Trash2 class="size-4" :stroke-width="1.5" />
                  </button>
                </template>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <form v-if="can.manage" class="card border-base-300 h-fit space-y-3 border p-4" @submit.prevent="submit">
        <h2 class="text-sm font-semibold">{{ editing ? $t('Edit view :name', { name: editing.name }) : $t('New view') }}</h2>
        <FormField id="view-name" :label="$t('Name')" :error="form.errors.name">
          <input id="view-name" v-model="form.name" class="input w-full font-mono" placeholder="lan" required maxlength="80" />
        </FormField>
        <FormField id="view-cidrs" :label="$t('Client CIDRs (one per line)')">
          <textarea id="view-cidrs" v-model="form.cidrs" rows="4" class="textarea w-full font-mono text-sm" placeholder="10.0.0.0/8&#10;fd00::/8" required />
          <p v-for="message in cidrErrors" :key="message" class="text-error mt-1 text-xs" role="alert">{{ message }}</p>
        </FormField>
        <FormField id="view-priority" :label="$t('Priority (lower = evaluated first)')" :error="form.errors.priority">
          <input id="view-priority" v-model.number="form.priority" type="number" min="0" max="65535" class="input w-full font-mono" required />
        </FormField>
        <div v-if="!editing?.is_default">
          <label class="flex cursor-pointer items-center gap-2 text-sm">
            <input v-model="form.inherit_default" type="checkbox" class="switch switch-primary switch-sm" />
            {{ $t('Inherit zones from the default view') }}
          </label>
          <p class="text-base-content/60 mt-1 text-xs">
            {{ form.inherit_default
              ? $t('Names this view does not have are answered by the default view.')
              : $t('Isolated: names this view does not have get NXDOMAIN; the default view is never consulted.') }}
          </p>
          <p v-if="form.errors.inherit_default" class="text-error text-xs" role="alert">{{ form.errors.inherit_default }}</p>
        </div>
        <div class="flex gap-2">
          <button type="submit" class="btn btn-primary btn-sm flex-1" :disabled="form.processing">

            <component :is="editing ? Save : Plus" class="size-4" :stroke-width="1.5" /> {{ editing ? $t('Save') : $t('Create') }}
          </button>
          <button v-if="editing" type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Cancel')" @click="reset"><X class="size-4" :stroke-width="1.5" /></button>
        </div>
      </form>
    </div>
  </AppLayout>
</template>
