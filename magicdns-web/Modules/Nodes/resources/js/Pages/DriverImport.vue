<script setup lang="ts">
import { Head, Link, useForm } from '@inertiajs/vue3';
import { ArrowLeft, Download, TriangleAlert } from 'lucide-vue-next';
import { computed, ref } from 'vue';
import AppLayout from '@/Layouts/AppLayout.vue';

interface PreviewZone {
    name: string;
    type: string;
    serial: number;
    records: number;
    warnings: string[];
    exists: boolean;
}

interface ImportResult {
    created: { name: string; imported: number; warnings: string[]; linked: boolean; not_linked_reason: string | null }[];
    skipped: { name: string; reason: string }[];
}

const props = defineProps<{
    node: { id: string; name: string; driver_type: string; sync_mode: string };
    zones: PreviewZone[];
    error: string | null;
    canImport: boolean;
}>();

const form = useForm({ zones: props.zones.filter((z) => !z.exists).map((z) => z.name), link: false });
const result = ref<ImportResult | null>(null);
const allSelected = computed(() => form.zones.length > 0 && form.zones.length === props.zones.filter((z) => !z.exists).length);
const toggleAll = () => (form.zones = allSelected.value ? [] : props.zones.filter((z) => !z.exists).map((z) => z.name));

const submit = () =>
    form.post(`/nodes/${props.node.id}/import`, {
        preserveScroll: true,
        onFlash: (flash) => (result.value = (flash.importResult as ImportResult | undefined) ?? null),
    });
</script>

<template>
  <Head :title="$t('Import zones')" />
  <AppLayout :title="$t('Import zones')">
    <div class="mb-4 flex flex-wrap items-center gap-2">
      <Link href="/drivers" class="btn btn-text btn-sm"><ArrowLeft class="size-4" :stroke-width="1.5" /> {{ $t('Drivers & Integrations') }}</Link>
      <h2 class="font-mono text-sm font-semibold">{{ node.name }}</h2>
      <span class="badge badge-soft badge-sm">{{ $t(`driver.${node.driver_type}`) }}</span>
    </div>

    <div v-if="error" class="alert alert-soft alert-error mb-4" role="alert">{{ $t('Could not read the zones from the server: :error', { error }) }}</div>

    <div v-if="result" class="card border-base-300 mb-4 border p-4" role="status">
      <h3 class="mb-2 text-sm font-semibold">{{ $t('Import result') }}</h3>
      <ul class="space-y-2 text-sm">
        <li v-for="zone in result.created" :key="zone.name">
          <span class="text-success font-mono">{{ zone.name }}</span>
          <span class="text-base-content/70"> · {{ $t(':count records imported', { count: String(zone.imported) }) }}</span>
          <span v-if="zone.linked" class="badge badge-soft badge-success badge-sm ml-1">{{ $t('Linked') }}</span>
          <p v-if="zone.not_linked_reason" class="text-warning mt-1 flex items-start gap-1 text-xs">
            <TriangleAlert class="mt-0.5 size-3.5 shrink-0" :stroke-width="1.5" /> {{ zone.not_linked_reason }}
          </p>
          <ul v-if="zone.warnings.length" class="text-warning mt-1 list-disc pl-5 text-xs">
            <li v-for="(warning, i) in zone.warnings" :key="i">{{ warning }}</li>
          </ul>
        </li>
        <li v-for="zone in result.skipped" :key="zone.name">
          <span class="text-base-content/60 font-mono">{{ zone.name }}</span>
          <span class="text-error"> · {{ zone.reason }}</span>
        </li>
      </ul>
    </div>

    <form class="card border-base-300 border" @submit.prevent="submit">
      <div class="overflow-x-auto">
        <table class="table">
          <thead>
            <tr>
              <th class="w-8">
                <input type="checkbox" class="checkbox checkbox-sm" :checked="allSelected" :aria-label="$t('Select all')" @change="toggleAll" />
              </th>
              <th>{{ $t('Zone') }}</th>
              <th>{{ $t('Serial') }}</th>
              <th>{{ $t('Records') }}</th>
              <th>{{ $t('Warnings') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="zone in zones" :key="zone.name">
              <td>
                <input v-model="form.zones" type="checkbox" class="checkbox checkbox-sm" :value="zone.name" :disabled="zone.exists" :aria-label="zone.name" />
              </td>
              <td class="font-mono">
                {{ zone.name }}
                <span v-if="zone.exists" class="badge badge-soft badge-sm ml-1">{{ $t('Already in MagicDNS') }}</span>
              </td>
              <td class="font-mono text-sm">{{ zone.serial }}</td>
              <td class="font-mono text-sm">{{ zone.records }}</td>
              <td class="text-sm">
                <details v-if="zone.warnings.length">
                  <summary class="text-warning flex cursor-pointer items-center gap-1">
                    <TriangleAlert class="size-4" :stroke-width="1.5" /> {{ zone.warnings.length }}
                  </summary>
                  <ul class="mt-1 list-disc pl-5 text-xs">
                    <li v-for="(warning, i) in zone.warnings" :key="i">{{ warning }}</li>
                  </ul>
                </details>
                <span v-else class="text-base-content/50">—</span>
              </td>
            </tr>
            <tr v-if="!zones.length && !error">
              <td colspan="5" class="text-base-content/60 py-8 text-center">{{ $t('The server has no zones.') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="border-base-300 flex flex-wrap items-center gap-3 border-t p-4">
        <div v-if="node.sync_mode === 'managed'" class="text-sm">
          <label class="flex items-center gap-2">
            <input v-model="form.link" type="checkbox" class="checkbox checkbox-sm" aria-describedby="link-help" />
            {{ $t('Link imported zones to this node (MagicDNS takes over)') }}
          </label>
          <p id="link-help" class="text-base-content/60 mt-1 pl-6 text-xs">
            {{ $t('Zones with warnings are imported but not linked: the push would delete from the server the records MagicDNS did not import.') }}
          </p>
        </div>
        <p v-if="form.errors.zones" class="text-error text-xs" role="alert">{{ form.errors.zones }}</p>
        <p v-if="!canImport" class="text-base-content/60 text-xs">{{ $t('Importing needs the global zones.manage permission.') }}</p>
        <button type="submit" class="btn btn-primary btn-sm ml-auto" :disabled="form.processing || !form.zones.length || !canImport">
          <Download class="size-4" :stroke-width="1.5" /> {{ $t('Import :count zones', { count: String(form.zones.length) }) }}
        </button>
      </div>
    </form>
  </AppLayout>
</template>
