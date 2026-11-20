<script setup lang="ts">
import { Head, useForm } from '@inertiajs/vue3';
import FormField from '@/Components/FormField.vue';
import AppLayout from '@/Layouts/AppLayout.vue';

const props = defineProps<{ settings: { organization_name: string; default_ttl: number } }>();

const form = useForm({ ...props.settings });
const save = () => form.put('/settings', { preserveScroll: true });
</script>

<template>
  <Head :title="$t('Settings')" />
  <AppLayout :title="$t('Settings')">
    <form class="card border-base-300 max-w-xl border" @submit.prevent="save">
      <div class="card-body gap-3">
        <h2 class="card-title text-base">{{ $t('General') }}</h2>
        <FormField id="org" :label="$t('Organization name')" :error="form.errors.organization_name">
          <input id="org" v-model="form.organization_name" class="input w-full" required />
        </FormField>
        <FormField id="ttl" :label="$t('Default TTL for new records (seconds)')" :error="form.errors.default_ttl">
          <input id="ttl" v-model.number="form.default_ttl" type="number" min="0" class="input w-40 font-mono" required />
        </FormField>
        <div><button class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save') }}</button></div>
      </div>
    </form>
  </AppLayout>
</template>
