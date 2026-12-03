<script setup lang="ts">
import { Head, Link, useForm, usePage } from '@inertiajs/vue3';
import { LogIn } from 'lucide-vue-next';
import { ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import AuthLayout from '@/Layouts/AuthLayout.vue';
import type { SharedProps } from '@/types';

const props = defineProps<{ status?: string | null; sso: { enabled: boolean; required: boolean } }>();

const page = usePage<SharedProps>();
// SSO required: the password form is only for emergency accounts, behind a toggle.
const showPassword = ref(!props.sso.required);
const form = useForm({ email: '', password: '', remember: false });
const submit = () => form.post('/login', { onFinish: () => form.reset('password') });
</script>

<template>
  <Head :title="$t('Sign in')" />
  <AuthLayout :title="$t('Sign in')" :description="$t('Access the MagicDNS Control Plane.')">
    <div v-if="status" class="alert alert-soft alert-success text-sm" role="status">{{ status }}</div>
    <div v-if="!showPassword && page.props.errors.email" class="alert alert-soft alert-error text-sm" role="alert">{{ page.props.errors.email }}</div>

    <template v-if="sso.enabled">
      <!-- Full navigation: the SSO route redirects to the IdP. -->
      <a href="/sso/login" class="btn w-full" :class="sso.required ? 'btn-primary' : 'btn-outline'">
        <LogIn class="size-4" :stroke-width="1.5" /> {{ $t('Sign in with SSO') }}
      </a>
      <div v-if="!sso.required" class="divider text-base-content/50 my-0 text-xs">{{ $t('or') }}</div>
      <button
        v-else
        type="button"
        class="btn btn-text btn-sm w-full"
        :aria-expanded="showPassword"
        aria-controls="password-login"
        @click="showPassword = !showPassword"
      >
        {{ $t('Emergency account') }}
      </button>
    </template>

    <form v-if="showPassword" id="password-login" class="space-y-3" @submit.prevent="submit">
      <FormField id="email" :label="$t('E-mail')" :error="form.errors.email">
        <input id="email" v-model="form.email" type="email" class="input w-full" autocomplete="username" required autofocus />
      </FormField>
      <FormField id="password" :label="$t('Password')" :error="form.errors.password">
        <input id="password" v-model="form.password" type="password" class="input w-full" autocomplete="current-password" required />
      </FormField>
      <div class="flex items-center justify-between text-sm">
        <label class="flex items-center gap-2">
          <input v-model="form.remember" type="checkbox" class="checkbox checkbox-sm" />
          {{ $t('Remember me') }}
        </label>
        <Link href="/forgot-password" class="link link-primary">{{ $t('Forgot password?') }}</Link>
      </div>
      <button type="submit" class="btn btn-primary w-full" :disabled="form.processing">{{ $t('Sign in') }}</button>
    </form>
  </AuthLayout>
</template>
