<script setup lang="ts">
import { Head, useForm } from '@inertiajs/vue3';
import FormField from '@/Components/FormField.vue';
import AuthLayout from '@/Layouts/AuthLayout.vue';

const form = useForm({ password: '' });
const submit = () => form.post('/user/confirm-password', { onFinish: () => form.reset() });
</script>

<template>
  <Head :title="$t('Confirm password')" />
  <AuthLayout :title="$t('Confirm password')" :description="$t('This area is protected. Confirm your password to continue.')">
    <form class="space-y-3" @submit.prevent="submit">
      <FormField id="password" :label="$t('Password')" :error="form.errors.password">
        <input id="password" v-model="form.password" type="password" class="input w-full" autocomplete="current-password" required autofocus />
      </FormField>
      <button type="submit" class="btn btn-primary w-full" :disabled="form.processing">{{ $t('Confirm') }}</button>
    </form>
  </AuthLayout>
</template>
