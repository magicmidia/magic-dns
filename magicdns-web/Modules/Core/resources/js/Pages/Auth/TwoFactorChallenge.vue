<script setup lang="ts">
import { Head, useForm } from '@inertiajs/vue3';
import { ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import AuthLayout from '@/Layouts/AuthLayout.vue';

const useRecovery = ref(false);
const form = useForm({ code: '', recovery_code: '' });
const submit = () => form.post('/two-factor-challenge');
</script>

<template>
  <Head :title="$t('Two-factor authentication')" />
  <AuthLayout
    :title="$t('Two-factor authentication')"
    :description="useRecovery ? $t('Enter one of your recovery codes.') : $t('Enter the code from your authenticator app.')"
  >
    <form class="space-y-3" @submit.prevent="submit">
      <FormField v-if="!useRecovery" id="code" :label="$t('Code')" :error="form.errors.code">
        <input id="code" v-model="form.code" inputmode="numeric" autocomplete="one-time-code" class="input w-full font-mono" autofocus />
      </FormField>
      <FormField v-else id="recovery_code" :label="$t('Recovery code')" :error="form.errors.recovery_code">
        <input id="recovery_code" v-model="form.recovery_code" class="input w-full font-mono" autocomplete="one-time-code" />
      </FormField>
      <button type="submit" class="btn btn-primary w-full" :disabled="form.processing">{{ $t('Verify') }}</button>
      <button type="button" class="btn btn-text btn-sm w-full" @click="useRecovery = !useRecovery">
        {{ useRecovery ? $t('Use authenticator code') : $t('Use a recovery code') }}
      </button>
    </form>
  </AuthLayout>
</template>
