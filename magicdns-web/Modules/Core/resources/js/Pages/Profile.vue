<script setup lang="ts">
import { Head, router, useForm } from '@inertiajs/vue3';
import { useClipboard } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { Copy, KeyRound, Trash2 } from 'lucide-vue-next';
import { onMounted, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import { useAuth } from '@/composables/useAuth';

interface ApiToken {
    id: string;
    name: string;
    abilities: string[];
    last_used_at: string | null;
    expires_at: string | null;
    created_at: string | null;
}

const props = defineProps<{ twoFactorPending: boolean; apiTokens: ApiToken[]; apiAbilities: string[] }>();
const { user } = useAuth();

const profile = useForm({ name: user.value?.name ?? '', email: user.value?.email ?? '' });
const password = useForm({ current_password: '', password: '', password_confirmation: '' });
const confirm = useForm({ code: '' });

const qrSvg = ref<string | null>(null);
const recoveryCodes = ref<string[]>([]);

// Fortify's QR/recovery endpoints answer JSON; same-origin GETs need no CSRF token.
const getJson = async <T,>(url: string): Promise<T> =>
    (await fetch(url, { headers: { Accept: 'application/json' }, credentials: 'same-origin' })).json() as Promise<T>;

const loadSetup = async () => {
    qrSvg.value = (await getJson<{ svg: string }>('/user/two-factor-qr-code')).svg;
};
const loadRecoveryCodes = async () => {
    recoveryCodes.value = await getJson<string[]>('/user/two-factor-recovery-codes');
};

onMounted(() => {
    if (props.twoFactorPending) loadSetup();
});

const enable2fa = () => router.post('/user/two-factor-authentication', {}, { preserveScroll: true, onSuccess: loadSetup });
const confirm2fa = () =>
    confirm.post('/user/confirmed-two-factor-authentication', {
        errorBag: 'confirmTwoFactorAuthentication',
        preserveScroll: true,
        onSuccess: () => {
            qrSvg.value = null;
            loadRecoveryCodes();
        },
    });
const disable2fa = () => router.delete('/user/two-factor-authentication', { preserveScroll: true });

const saveProfile = () => profile.put('/user/profile-information', { errorBag: 'updateProfileInformation', preserveScroll: true });
const savePassword = () =>
    password.put('/user/password', { errorBag: 'updatePassword', preserveScroll: true, onSuccess: () => password.reset() });

const tokenForm = useForm<{ name: string; abilities: string[]; expires_in_days: number | null }>({
    name: '',
    abilities: [],
    expires_in_days: null,
});
const newToken = ref<string | null>(null);
const { copy, copied } = useClipboard();
const formatTime = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '—');

const createToken = () =>
    tokenForm
        .transform((data) => ({ ...data, expires_in_days: data.expires_in_days || null }))
        .post('/profile/tokens', {
            preserveScroll: true,
            onFlash: (flash) => (newToken.value = (flash.apiToken as string | undefined) ?? null),
            onSuccess: () => tokenForm.reset(),
        });
const revokeToken = (token: ApiToken) => {
    if (window.confirm(trans('Revoke token :name? Clients using it stop working immediately.', { name: token.name }))) {
        router.delete(`/profile/tokens/${token.id}`, { preserveScroll: true });
    }
};
</script>

<template>
  <Head :title="$t('Profile')" />
  <AppLayout :title="$t('Profile')">
    <div class="grid max-w-3xl gap-4">
      <section class="card border-base-300 border">
        <form class="card-body gap-3" @submit.prevent="saveProfile">
          <h2 class="card-title text-base">{{ $t('Profile information') }}</h2>
          <FormField id="name" :label="$t('Name')" :error="profile.errors.name">
            <input id="name" v-model="profile.name" class="input w-full" required />
          </FormField>
          <FormField id="email" :label="$t('E-mail')" :error="profile.errors.email">
            <input id="email" v-model="profile.email" type="email" class="input w-full" required />
          </FormField>
          <div><button class="btn btn-primary btn-sm" :disabled="profile.processing">{{ $t('Save') }}</button></div>
        </form>
      </section>

      <section class="card border-base-300 border">
        <form class="card-body gap-3" @submit.prevent="savePassword">
          <h2 class="card-title text-base">{{ $t('Password') }}</h2>
          <FormField id="current_password" :label="$t('Current password')" :error="password.errors.current_password">
            <input id="current_password" v-model="password.current_password" type="password" class="input w-full" autocomplete="current-password" />
          </FormField>
          <FormField id="new_password" :label="$t('New password')" :error="password.errors.password">
            <input id="new_password" v-model="password.password" type="password" class="input w-full" autocomplete="new-password" />
          </FormField>
          <FormField id="password_confirmation" :label="$t('Confirm new password')">
            <input id="password_confirmation" v-model="password.password_confirmation" type="password" class="input w-full" autocomplete="new-password" />
          </FormField>
          <div><button class="btn btn-primary btn-sm" :disabled="password.processing">{{ $t('Save password') }}</button></div>
        </form>
      </section>

      <section class="card border-base-300 border">
        <div class="card-body gap-3">
          <h2 class="card-title text-base">
            <ShieldCheck class="size-5" :stroke-width="1.5" />
            {{ $t('Two-factor authentication (TOTP)') }}
            <span class="badge badge-soft" :class="user?.two_factor_enabled ? 'badge-success' : 'badge-warning'">
              {{ user?.two_factor_enabled ? $t('Enabled') : $t('Disabled') }}
            </span>
          </h2>

          <template v-if="user?.two_factor_enabled">
            <div v-if="recoveryCodes.length" class="bg-base-200 rounded-lg p-3">
              <p class="mb-2 text-sm">{{ $t('Store these recovery codes in a safe place:') }}</p>
              <ul class="grid grid-cols-2 gap-1 font-mono text-sm">
                <li v-for="code in recoveryCodes" :key="code">{{ code }}</li>
              </ul>
            </div>
            <div class="flex flex-wrap gap-2">
              <button class="btn btn-soft btn-sm" @click="loadRecoveryCodes">{{ $t('Show recovery codes') }}</button>
              <button class="btn btn-soft btn-error btn-sm" @click="disable2fa">{{ $t('Disable') }}</button>
            </div>
          </template>

          <template v-else-if="qrSvg">
            <p class="text-sm">{{ $t('Scan the QR code with your authenticator app and enter the code to confirm.') }}</p>
            <div class="w-fit rounded-lg bg-white p-3" v-html="qrSvg" />
            <form class="flex items-end gap-2" @submit.prevent="confirm2fa">
              <FormField id="totp" :label="$t('Code')" :error="confirm.errors.code">
                <input id="totp" v-model="confirm.code" inputmode="numeric" class="input w-40 font-mono" autocomplete="one-time-code" />
              </FormField>
              <button class="btn btn-primary btn-sm" :disabled="confirm.processing">{{ $t('Confirm') }}</button>
            </form>
          </template>

          <div v-else>
            <p class="text-base-content/60 mb-3 text-sm">{{ $t('Protect your account with a code from an authenticator app.') }}</p>
            <button class="btn btn-primary btn-sm" @click="enable2fa">{{ $t('Enable') }}</button>
          </div>
        </div>
      </section>

      <section id="api-tokens" class="card border-base-300 scroll-mt-20 border">
        <div class="card-body gap-3">
          <h2 class="card-title flex items-center gap-2 text-base">
            <KeyRound class="size-5" :stroke-width="1.5" />
            {{ $t('API tokens') }}
          </h2>
          <p class="text-base-content/60 text-sm">{{ $t('Personal tokens for the CLI, Terraform and CI/CD (API v1).') }}</p>

          <div v-if="newToken" class="bg-base-200 space-y-2 rounded-lg p-3">
            <p class="text-sm">{{ $t('Copy the token now. It is shown only once.') }}</p>
            <div class="flex items-center gap-2">
              <code class="min-w-0 flex-1 break-all font-mono text-sm">{{ newToken }}</code>
              <button type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Copy')" @click="copy(newToken)">
                <Copy class="size-4" :stroke-width="1.5" />
              </button>
            </div>
            <p v-if="copied" class="text-success text-xs" role="status">{{ $t('Copied.') }}</p>
          </div>

          <form v-if="apiAbilities.length" class="grid gap-3" @submit.prevent="createToken">
            <FormField id="token_name" :label="$t('Token name')" :error="tokenForm.errors.name">
              <input id="token_name" v-model="tokenForm.name" class="input w-full" maxlength="100" required />
            </FormField>
            <fieldset>
              <legend class="mb-1 text-sm">{{ $t('Abilities') }}</legend>
              <div class="flex flex-wrap gap-x-4 gap-y-1">
                <label v-for="ability in apiAbilities" :key="ability" class="flex items-center gap-2 text-sm">
                  <input v-model="tokenForm.abilities" type="checkbox" class="checkbox checkbox-sm" :value="ability" />
                  <span class="font-mono">{{ ability }}</span>
                </label>
              </div>
              <p v-if="tokenForm.errors.abilities" class="text-error mt-1 text-xs">{{ tokenForm.errors.abilities }}</p>
            </fieldset>
            <FormField id="token_expires" :label="$t('Expires in (days, optional)')" :error="tokenForm.errors.expires_in_days">
              <input id="token_expires" v-model.number="tokenForm.expires_in_days" type="number" min="1" max="3650" class="input w-40" />
            </FormField>
            <div>
              <button class="btn btn-primary btn-sm" :disabled="tokenForm.processing || !tokenForm.abilities.length">{{ $t('Create token') }}</button>
            </div>
          </form>

          <div class="overflow-x-auto">
            <table class="table-sm table">
              <thead>
                <tr>
                  <th>{{ $t('Name') }}</th>
                  <th>{{ $t('Abilities') }}</th>
                  <th>{{ $t('Last used') }}</th>
                  <th>{{ $t('Expires') }}</th>
                  <th><span class="sr-only">{{ $t('Actions') }}</span></th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="token in apiTokens" :key="token.id">
                  <td>{{ token.name }}</td>
                  <td class="font-mono text-xs">{{ token.abilities.join(', ') }}</td>
                  <td class="text-sm">{{ formatTime(token.last_used_at) }}</td>
                  <td class="text-sm">{{ token.expires_at ? formatTime(token.expires_at) : $t('Never') }}</td>
                  <td class="text-end">
                    <button type="button" class="btn btn-text btn-error btn-sm btn-square" :aria-label="$t('Revoke')" @click="revokeToken(token)">
                      <Trash2 class="size-4" :stroke-width="1.5" />
                    </button>
                  </td>
                </tr>
                <tr v-if="!apiTokens.length">
                  <td colspan="5" class="text-base-content/60 py-6 text-center">{{ $t('No API tokens yet.') }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  </AppLayout>
</template>
