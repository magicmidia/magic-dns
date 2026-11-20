<script setup lang="ts">
import { Head, Link, useForm } from '@inertiajs/vue3';
import FormField from '@/Components/FormField.vue';
import AuthLayout from '@/Layouts/AuthLayout.vue';

defineProps<{ status?: string | null }>();

const form = useForm({ email: '', password: '', remember: false });
const submit = () => form.post('/login', { onFinish: () => form.reset('password') });
</script>

<template>
  <Head :title="$t('Sign in')" />
  <AuthLayout :title="$t('Sign in')" :description="$t('Access the MagicDNS Control Plane.')">
    <div v-if="status" class="alert alert-soft alert-success text-sm">{{ status }}</div>
    <form class="space-y-3" @submit.prevent="submit">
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
