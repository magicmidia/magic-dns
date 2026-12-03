<script setup lang="ts">
import { Head, useForm } from '@inertiajs/vue3';
import FormField from '@/Components/FormField.vue';
import AuthLayout from '@/Layouts/AuthLayout.vue';

const props = defineProps<{ name: string; email: string; action: string }>();

const form = useForm({ password: '', password_confirmation: '' });
// `action` is the signed URL itself (signature + stamp in the query string).
const submit = () => form.post(props.action, { onFinish: () => form.reset() });
</script>

<template>
  <Head :title="$t('Accept invitation')" />
  <AuthLayout :title="$t('Accept invitation')" :description="$t('An account was created for you. Choose your password to activate it.')">
    <dl class="bg-base-200 grid gap-1 rounded-lg p-3 text-sm">
      <div class="flex gap-2"><dt class="text-base-content/60 w-16">{{ $t('Name') }}</dt><dd class="min-w-0 truncate">{{ name }}</dd></div>
      <div class="flex gap-2"><dt class="text-base-content/60 w-16">{{ $t('E-mail') }}</dt><dd class="min-w-0 truncate">{{ email }}</dd></div>
    </dl>
    <form class="space-y-3" @submit.prevent="submit">
      <input type="email" :value="email" autocomplete="username" class="hidden" aria-hidden="true" tabindex="-1" readonly />
      <FormField id="password" :label="$t('Password')" :error="form.errors.password">
        <input id="password" v-model="form.password" type="password" class="input w-full" autocomplete="new-password" required autofocus />
      </FormField>
      <FormField id="password_confirmation" :label="$t('Confirm password')">
        <input id="password_confirmation" v-model="form.password_confirmation" type="password" class="input w-full" autocomplete="new-password" required />
      </FormField>
      <button type="submit" class="btn btn-primary w-full" :disabled="form.processing">{{ $t('Activate account') }}</button>
    </form>
  </AuthLayout>
</template>
