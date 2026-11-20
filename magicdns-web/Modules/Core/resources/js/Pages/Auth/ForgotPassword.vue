<script setup lang="ts">
import { Head, Link, useForm } from '@inertiajs/vue3';
import FormField from '@/Components/FormField.vue';
import AuthLayout from '@/Layouts/AuthLayout.vue';

defineProps<{ status?: string | null }>();

const form = useForm({ email: '' });
const submit = () => form.post('/forgot-password');
</script>

<template>
  <Head :title="$t('Forgot password?')" />
  <AuthLayout :title="$t('Forgot password?')" :description="$t('We will e-mail you a link to choose a new password.')">
    <div v-if="status" class="alert alert-soft alert-success text-sm">{{ status }}</div>
    <form class="space-y-3" @submit.prevent="submit">
      <FormField id="email" :label="$t('E-mail')" :error="form.errors.email">
        <input id="email" v-model="form.email" type="email" class="input w-full" autocomplete="username" required autofocus />
      </FormField>
      <button type="submit" class="btn btn-primary w-full" :disabled="form.processing">{{ $t('Send link') }}</button>
      <Link href="/login" class="btn btn-text btn-sm w-full">{{ $t('Back to sign in') }}</Link>
    </form>
  </AuthLayout>
</template>
