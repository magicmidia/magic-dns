<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { Pencil } from 'lucide-vue-next';
import { ref } from 'vue';
import FormField from '@/Components/FormField.vue';

export interface Soa {
    soa_primary_ns: string;
    soa_admin_email: string;
    soa_refresh: number;
    soa_retry: number;
    soa_expire: number;
    soa_minimum: number;
}

const props = defineProps<{ zoneId: string; soa: Soa; canEdit: boolean }>();

const editing = ref(false);
const form = useForm({ ...props.soa });
const timers = ['soa_refresh', 'soa_retry', 'soa_expire', 'soa_minimum'] as const;
const labels: Record<(typeof timers)[number], string> = {
    soa_refresh: 'Refresh',
    soa_retry: 'Retry',
    soa_expire: 'Expire',
    soa_minimum: 'Minimum (negative TTL)',
};

const save = () =>
    form.put(`/zones/${props.zoneId}/soa`, {
        preserveScroll: true,
        onSuccess: () => {
            form.defaults();
            editing.value = false;
        },
    });
</script>

<template>
  <div class="card border-base-300 border">
    <div class="card-body gap-2 text-sm">
      <div class="flex items-center justify-between">
        <h3 class="font-medium">SOA</h3>
        <button v-if="canEdit && !editing" class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="editing = true">
          <Pencil class="size-4" :stroke-width="1.5" />
        </button>
      </div>

      <template v-if="!editing">
        <p class="font-mono">{{ soa.soa_primary_ns }}</p>
        <p class="text-base-content/60">{{ soa.soa_admin_email }}</p>
        <dl class="grid grid-cols-2 gap-x-2 font-mono text-xs">
          <template v-for="t in timers" :key="t">
            <dt class="text-base-content/60">{{ $t(labels[t]) }}</dt>
            <dd class="text-right">{{ soa[t] }}</dd>
          </template>
        </dl>
      </template>

      <form v-else class="space-y-2" @submit.prevent="save">
        <FormField id="soa-ns" :label="$t('Primary name server')" :error="form.errors.soa_primary_ns">
          <input id="soa-ns" v-model="form.soa_primary_ns" class="input input-sm w-full font-mono" required />
        </FormField>
        <FormField id="soa-email" :label="$t('Administrator e-mail')" :error="form.errors.soa_admin_email">
          <input id="soa-email" v-model="form.soa_admin_email" type="email" class="input input-sm w-full" required />
        </FormField>
        <FormField v-for="t in timers" :id="t" :key="t" :label="`${$t(labels[t])} (s)`" :error="form.errors[t]">
          <input :id="t" v-model.number="form[t]" type="number" min="0" class="input input-sm w-full font-mono" required />
        </FormField>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn btn-text btn-sm" @click="form.reset(); editing = false">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </div>
  </div>
</template>
