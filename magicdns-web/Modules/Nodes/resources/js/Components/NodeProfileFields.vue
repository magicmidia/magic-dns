<script setup lang="ts">
import type { InertiaForm } from '@inertiajs/vue3';
import FormField from '@/Components/FormField.vue';
import { ENVIRONMENTS, type NodeProfileData } from '../driverTypes';

/**
 * Server profile fields (M-SRV steps "Identificação" and "Monitoramento", docs/16 C32), shared by the add-server
 * wizard and the server detail page. Send with `profilePayload`.
 */
defineProps<{ form: InertiaForm<NodeProfileData>; part: 'identity' | 'monitoring'; idPrefix: string }>();
</script>

<template>
  <div v-if="part === 'identity'" class="grid gap-3 sm:grid-cols-2">
    <FormField :id="`${idPrefix}-label`" :label="$t('Label')" :error="form.errors.label">
      <input :id="`${idPrefix}-label`" v-model="form.label" class="input w-full" maxlength="120" placeholder="NS5" />
    </FormField>
    <FormField :id="`${idPrefix}-location`" :label="$t('Location')" :error="form.errors.location">
      <input :id="`${idPrefix}-location`" v-model="form.location" class="input w-full" maxlength="120" />
    </FormField>
    <FormField :id="`${idPrefix}-ipv4`" label="IPv4" :error="form.errors.ipv4">
      <input :id="`${idPrefix}-ipv4`" v-model="form.ipv4" class="input w-full font-mono" inputmode="decimal" placeholder="192.0.2.53" />
    </FormField>
    <FormField :id="`${idPrefix}-ipv6`" :label="$t('IPv6 (optional)')" :error="form.errors.ipv6">
      <input :id="`${idPrefix}-ipv6`" v-model="form.ipv6" class="input w-full font-mono" placeholder="2001:db8::53" />
    </FormField>
    <FormField :id="`${idPrefix}-env`" :label="$t('Environment')" :error="form.errors.environment">
      <select :id="`${idPrefix}-env`" v-model="form.environment" class="select w-full">
        <option value="">—</option>
        <option v-for="env in ENVIRONMENTS" :key="env" :value="env">{{ $t(`setting.environment.${env}`) }}</option>
      </select>
    </FormField>
  </div>

  <div v-else class="space-y-3">
    <label class="flex cursor-pointer items-center gap-3 text-sm">
      <input v-model="form.monitoring_enabled" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Monitor this server') }}
    </label>
    <fieldset v-if="form.monitoring_enabled" class="space-y-3">
      <legend class="sr-only">{{ $t('Monitoring') }}</legend>
      <div class="grid gap-3 sm:grid-cols-2">
        <FormField :id="`${idPrefix}-interval`" :label="$t('Check interval (s)')" :error="form.errors['monitoring.interval_seconds' as keyof NodeProfileData]">
          <input :id="`${idPrefix}-interval`" v-model.number="form.monitoring.interval_seconds" type="number" min="10" max="3600" class="input w-full font-mono" required />
        </FormField>
        <FormField :id="`${idPrefix}-timeout`" :label="$t('Timeout (ms)')" :error="form.errors['monitoring.timeout_ms' as keyof NodeProfileData]">
          <input :id="`${idPrefix}-timeout`" v-model.number="form.monitoring.timeout_ms" type="number" min="100" max="30000" class="input w-full font-mono" required />
        </FormField>
        <FormField :id="`${idPrefix}-query`" :label="$t('Test query')" :error="form.errors['monitoring.test_query' as keyof NodeProfileData]">
          <input :id="`${idPrefix}-query`" v-model="form.monitoring.test_query" class="input w-full font-mono" maxlength="255" placeholder="example.com." />
        </FormField>
        <FormField :id="`${idPrefix}-lag`" :label="$t('Lag threshold (s)')" :error="form.errors['monitoring.lag_threshold_seconds' as keyof NodeProfileData]">
          <input :id="`${idPrefix}-lag`" v-model.number="form.monitoring.lag_threshold_seconds" type="number" min="1" max="86400" class="input w-full font-mono" required />
        </FormField>
      </div>
      <label class="flex cursor-pointer items-start gap-3 text-sm">
        <input v-model="form.monitoring.alert" type="checkbox" class="switch switch-primary switch-sm mt-0.5" />
        <span>{{ $t('Alert on failure') }}<span class="text-base-content/60 block text-xs">{{ $t('Uses the channels of Settings › Notifications.') }}</span></span>
      </label>
      <label class="flex cursor-pointer items-start gap-3 text-sm">
        <input v-model="form.monitoring.withdraw_ns" type="checkbox" class="switch switch-primary switch-sm mt-0.5" />
        <span>{{ $t('Withdraw from the NS set after 3 failures') }}<span class="text-base-content/60 block text-xs">{{ $t('Removes its NS records from the zones until it recovers.') }}</span></span>
      </label>
    </fieldset>
  </div>
</template>
