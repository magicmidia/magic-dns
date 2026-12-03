<script setup lang="ts">
import { Head, useForm } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { KeyRound } from 'lucide-vue-next';
import { computed, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import AuthLayout from '@/Layouts/AuthLayout.vue';
import { getAssertion, webAuthnSupported } from '@/composables/webauthn';

const props = defineProps<{ methods?: { totp: boolean; webauthn: boolean } }>();

const methods = computed(() => props.methods ?? { totp: true, webauthn: false });
const mode = ref<'totp' | 'recovery' | 'key'>(methods.value.totp || !methods.value.webauthn ? 'totp' : 'key');
const form = useForm({ code: '', recovery_code: '' });
const submit = () => form.post('/two-factor-challenge');

const keyBusy = ref(false);
const keyError = ref<string | null>(null);
const useKey = async () => {
    keyBusy.value = true;
    keyError.value = null;
    try {
        const { options } = (await window.axios.post('/two-factor-challenge/webauthn/options')).data;
        const { data } = await window.axios.post('/two-factor-challenge/webauthn', { credential: await getAssertion(options) });
        window.location.assign(data.redirect ?? '/');
    } catch (error) {
        const message = (error as { response?: { data?: { message?: string } } }).response?.data?.message;
        keyError.value = message ?? trans('The security key could not be verified.');
    } finally {
        keyBusy.value = false;
    }
};

const descriptions = {
    totp: 'Enter the code from your authenticator app.',
    recovery: 'Enter one of your recovery codes.',
    key: 'Use the security key registered on your account.',
};
</script>

<template>
  <Head :title="$t('Two-factor authentication')" />
  <AuthLayout :title="$t('Two-factor authentication')" :description="$t(descriptions[mode])">
    <div v-if="mode === 'key'" class="space-y-3">
      <p v-if="!webAuthnSupported()" class="alert alert-soft alert-warning text-sm">{{ $t('This browser does not support security keys.') }}</p>
      <button type="button" class="btn btn-primary w-full" :disabled="keyBusy || !webAuthnSupported()" @click="useKey">
        <span v-if="keyBusy" class="loading loading-spinner loading-sm" aria-hidden="true" />
        <KeyRound v-else class="size-4" :stroke-width="1.5" />
        {{ $t('Use security key') }}
      </button>
      <p v-if="keyError" class="text-error text-sm" role="alert">{{ keyError }}</p>
    </div>

    <form v-else class="space-y-3" @submit.prevent="submit">
      <FormField v-if="mode === 'totp'" id="code" :label="$t('Code')" :error="form.errors.code">
        <input id="code" v-model="form.code" inputmode="numeric" autocomplete="one-time-code" class="input w-full font-mono" autofocus />
      </FormField>
      <FormField v-else id="recovery_code" :label="$t('Recovery code')" :error="form.errors.recovery_code">
        <input id="recovery_code" v-model="form.recovery_code" class="input w-full font-mono" autocomplete="one-time-code" />
      </FormField>
      <button type="submit" class="btn btn-primary w-full" :disabled="form.processing">{{ $t('Verify') }}</button>
    </form>

    <div class="flex flex-col gap-1">
      <button v-if="mode !== 'totp' && methods.totp" type="button" class="btn btn-text btn-sm w-full" @click="mode = 'totp'">
        {{ $t('Use authenticator code') }}
      </button>
      <button v-if="mode !== 'key' && methods.webauthn" type="button" class="btn btn-text btn-sm w-full" @click="mode = 'key'">
        {{ $t('Use security key') }}
      </button>
      <button v-if="mode !== 'recovery'" type="button" class="btn btn-text btn-sm w-full" @click="mode = 'recovery'">
        {{ $t('Use a recovery code') }}
      </button>
    </div>
  </AuthLayout>
</template>
