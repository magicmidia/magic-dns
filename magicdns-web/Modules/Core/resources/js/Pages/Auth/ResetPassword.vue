<script setup lang="ts">
import { Head, useForm } from '@inertiajs/vue3';
import FormField from '@/Components/FormField.vue';
import AuthLayout from '@/Layouts/AuthLayout.vue';

const props = defineProps<{ token: string; email: string | null }>();

const form = useForm({ token: props.token, email: props.email ?? '', password: '', password_confirmation: '' });
const submit = () => form.post('/reset-password', { onFinish: () => form.reset('password', 'password_confirmation') });
</script>

<template>
  <Head :title="$t('Choose a new password')" />
  <AuthLayout :title="$t('Choose a new password')">
    <form class="space-y-3" @submit.prevent="submit">
      <FormField id="email" :label="$t('E-mail')" :error="form.errors.email">
        <input id="email" v-model="form.email" type="email" class="input w-full" autocomplete="username" required />
      </FormField>
      <FormField id="password" :label="$t('New password')" :error="form.errors.password">
        <input id="password" v-model="form.password" type="password" class="input w-full" autocomplete="new-password" required />
      </FormField>
      <FormField id="password_confirmation" :label="$t('Confirm new password')">
        <input id="password_confirmation" v-model="form.password_confirmation" type="password" class="input w-full" autocomplete="new-password" required />
      </FormField>
      <button type="submit" class="btn btn-primary w-full" :disabled="form.processing">{{ $t('Save password') }}</button>
    </form>
  </AuthLayout>
</template>
