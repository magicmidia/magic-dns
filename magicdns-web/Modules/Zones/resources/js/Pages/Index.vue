<script setup lang="ts">
import { Head, Link, router, useForm } from '@inertiajs/vue3';
import { watchDebounced } from '@vueuse/core';
import { Lock, Plus, Search } from 'lucide-vue-next';
import { ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import AppLayout from '@/Layouts/AppLayout.vue';

interface ZoneRow {
    id: string;
    name: string;
    type: string;
    serial: number;
    records_count: number;
    dnssec: boolean;
}

const props = defineProps<{
    zones: { data: ZoneRow[]; links: { url: string | null; label: string; active: boolean }[] };
    filters: { search: string };
    can: { manage: boolean };
}>();

const search = ref(props.filters.search);
watchDebounced(search, (value) => router.get('/zones', { search: value || undefined }, { preserveState: true, replace: true }), {
    debounce: 300,
});

const dialog = ref<HTMLDialogElement | null>(null);
const form = useForm({ name: '', soa_primary_ns: '', soa_admin_email: '' });
const create = () => form.post('/zones', { onSuccess: () => dialog.value?.close() });
</script>

<template>
  <Head :title="$t('Zones & Records')" />
  <AppLayout :title="$t('Zones & Records')">
    <div class="mb-4 flex flex-wrap items-center gap-2">
      <label class="input flex max-w-sm flex-1 items-center gap-2">
        <Search class="size-4 shrink-0 opacity-60" :stroke-width="1.5" />
        <input v-model="search" type="search" class="grow" :placeholder="$t('Search zones')" :aria-label="$t('Search zones')" />
      </label>
      <button v-if="can.manage" class="btn btn-primary btn-sm ml-auto" @click="dialog?.showModal()">
        <Plus class="size-4" :stroke-width="1.5" /> {{ $t('New zone') }}
      </button>
    </div>

    <div class="card border-base-300 overflow-x-auto border">
      <table class="table">
        <thead>
          <tr>
            <th>{{ $t('Zone') }}</th>
            <th>{{ $t('Type') }}</th>
            <th>{{ $t('Serial') }}</th>
            <th>{{ $t('Records') }}</th>
            <th>DNSSEC</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="zone in zones.data" :key="zone.id" class="hover">
            <td><Link :href="`/zones/${zone.id}`" class="link link-hover font-mono">{{ zone.name }}</Link></td>
            <td><span class="badge badge-soft badge-sm">{{ zone.type }}</span></td>
            <td class="font-mono text-sm">{{ zone.serial }}</td>
            <td>{{ zone.records_count }}</td>
            <td><Lock class="size-4" :class="zone.dnssec ? 'text-success' : 'opacity-30'" :stroke-width="1.5" /></td>
          </tr>
          <tr v-if="!zones.data.length">
            <td colspan="5" class="text-base-content/60 py-8 text-center">{{ $t('No zones yet.') }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-if="zones.links.length > 3" class="mt-3 flex flex-wrap gap-1">
      <Link
        v-for="link in zones.links"
        :key="link.label"
        :href="link.url ?? ''"
        class="btn btn-sm"
        :class="{ 'btn-primary': link.active, 'btn-disabled': !link.url }"
        preserve-state
        v-html="link.label"
      />
    </div>

    <dialog ref="dialog" class="m-auto bg-base-100 text-base-content w-full max-w-md rounded-[13px] p-0 backdrop:bg-black/40">
      <form class="space-y-3 p-5" @submit.prevent="create">
        <h2 class="text-lg font-semibold">{{ $t('New zone') }}</h2>
        <FormField id="zone-name" :label="$t('Zone name')" :error="form.errors.name">
          <input id="zone-name" v-model="form.name" class="input w-full font-mono" placeholder="example.com" required />
        </FormField>
        <FormField id="zone-ns" :label="$t('Primary name server')" :error="form.errors.soa_primary_ns">
          <input id="zone-ns" v-model="form.soa_primary_ns" class="input w-full font-mono" placeholder="ns1.example.com" required />
        </FormField>
        <FormField id="zone-email" :label="$t('Administrator e-mail')" :error="form.errors.soa_admin_email">
          <input id="zone-email" v-model="form.soa_admin_email" type="email" class="input w-full" placeholder="hostmaster@example.com" required />
        </FormField>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Create') }}</button>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
