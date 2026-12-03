<script setup lang="ts">
import { Head, Link, router, useForm } from '@inertiajs/vue3';
import { useClipboard } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { Copy, KeyRound, Plus, ShieldAlert, ShieldCheck, Star, Trash2 } from 'lucide-vue-next';
import { onMounted, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import PageTabs from '@/Components/PageTabs.vue';
import ZonePicker, { type ZoneRef } from '@/Components/ZonePicker.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import { useAuth } from '@/composables/useAuth';
import { useTheme } from '@/composables/useTheme';
import { createCredential, webAuthnSupported } from '@/composables/webauthn';
import ActivityList, { type ActivityEntry } from '../Components/ActivityList.vue';
import SessionList, { type PanelSession } from '../Components/SessionList.vue';

interface ApiToken {
    id: string;
    name: string;
    abilities: string[];
    zone_ids: string[] | null;
    last_used_at: string | null;
    expires_at: string | null;
    created_at: string | null;
}
type Preferences = Record<string, string | number | boolean | null>;

const props = defineProps<{
    twoFactorPending: boolean;
    compliance: 'two_factor_required' | 'password_expired' | null;
    profile: { name: string; email: string; phone: string | null; job_title: string | null; alternate_email: string | null; teams: string[]; auth_method: string; password_changed_at: string | null };
    preferences: Preferences;
    passwordPolicy: { min_length: number; history: number; expiry_days: number; uncompromised: boolean };
    securityKeys: { id: string; name: string; authenticator: string | null; last_used_at: string | null; created_at: string | null }[];
    sessions: PanelSession[];
    favorites: ZoneRef[];
    activity: ActivityEntry[];
    apiTokens: ApiToken[];
    apiAbilities: string[];
    apiTokensAllowed: boolean;
}>();
const { user } = useAuth();
const { mode } = useTheme();

const TABS = [
    { key: 'details', label: 'Personal data' },
    { key: 'security', label: 'Security' },
    { key: 'preferences', label: 'Preferences' },
    { key: 'api-tokens', label: 'API tokens' },
    { key: 'favorites', label: 'Favorite zones' },
    { key: 'activity', label: 'Activity' },
];
// EnforcePanelAccess sends the user here to fix 2FA or an expired password: open the Security tab.
const tab = ref(props.compliance ? 'security' : 'details');
const date = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '—');

// Personal data: name/e-mail through Fortify, the rest through /profile/details.
const account = useForm({ name: user.value?.name ?? props.profile.name, email: user.value?.email ?? props.profile.email });
const saveAccount = () => account.put('/user/profile-information', { errorBag: 'updateProfileInformation', preserveScroll: true });
const details = useForm({ phone: props.profile.phone ?? '', job_title: props.profile.job_title ?? '', alternate_email: props.profile.alternate_email ?? '' });
const saveDetails = () =>
    details.transform((d) => ({ phone: d.phone || null, job_title: d.job_title || null, alternate_email: d.alternate_email || null })).put('/profile/details', { preserveScroll: true });

// Password and TOTP (Fortify).
const password = useForm({ current_password: '', password: '', password_confirmation: '' });
const savePassword = () => password.put('/user/password', { errorBag: 'updatePassword', preserveScroll: true, onSuccess: () => password.reset() });
const confirm2fa = useForm({ code: '' });
const qrSvg = ref<string | null>(null);
const recoveryCodes = ref<string[]>([]);
const getJson = async <T,>(url: string): Promise<T> => (await window.axios.get<T>(url, { headers: { Accept: 'application/json' } })).data;
const loadSetup = async () => (qrSvg.value = (await getJson<{ svg: string }>('/user/two-factor-qr-code')).svg);
const loadRecoveryCodes = async () => (recoveryCodes.value = await getJson<string[]>('/user/two-factor-recovery-codes'));
onMounted(() => props.twoFactorPending && loadSetup());
const enable2fa = () => router.post('/user/two-factor-authentication', {}, { preserveScroll: true, onSuccess: loadSetup });
const confirmTotp = () =>
    confirm2fa.post('/user/confirmed-two-factor-authentication', {
        errorBag: 'confirmTwoFactorAuthentication',
        preserveScroll: true,
        onSuccess: () => {
            qrSvg.value = null;
            loadRecoveryCodes();
        },
    });
const disable2fa = () => {
    if (confirm(trans('Disable two-factor authentication?'))) router.delete('/user/two-factor-authentication', { preserveScroll: true });
};
const downloadCodes = () => {
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([recoveryCodes.value.join('\n') + '\n'], { type: 'text/plain' }));
    link.download = 'magicdns-recovery-codes.txt';
    link.click();
    URL.revokeObjectURL(link.href);
};

// Security keys (WebAuthn, second factor only).
const keyAlias = ref('');
const keyBusy = ref(false);
const keyError = ref<string | null>(null);
const addKey = async () => {
    keyBusy.value = true;
    keyError.value = null;
    try {
        const { options } = (await window.axios.post('/webauthn/register/options')).data;
        await window.axios.post('/webauthn/register', { credential: await createCredential(options), name: keyAlias.value || trans('Security key') });
        keyAlias.value = '';
        router.reload({ only: ['securityKeys'] });
    } catch (error) {
        const status = (error as { response?: { status?: number } }).response?.status;
        // 423 = the password confirmation expired (password.confirm middleware).
        keyError.value = status === 423 ? trans('Confirm your password again: reload the page.') : trans('The security key could not be added.');
    } finally {
        keyBusy.value = false;
    }
};
const removeKey = (key: { id: string; name: string }) => {
    if (confirm(trans('Remove the security key :name?', { name: key.name }))) router.delete(`/webauthn/${key.id}`, { preserveScroll: true });
};

// Preferences (PUT /preferences merges the keys sent).
const prefs = useForm<Preferences>({ ...props.preferences });
const savePrefs = () => {
    // Browser notifications need the browser's permission, asked on the click that turns them on.
    if (prefs.notify_browser && typeof Notification !== 'undefined' && Notification.permission === 'default') void Notification.requestPermission();
    prefs.put('/preferences', { preserveScroll: true, onSuccess: () => (mode.value = (prefs.theme as 'light' | 'dark' | 'system' | null) ?? 'system') });
};
const alerts = useForm({ security_alerts: !!props.preferences.security_alerts, two_factor_new_device_only: !!props.preferences.two_factor_new_device_only });
const saveAlerts = () => alerts.put('/preferences', { preserveScroll: true });
const timezones = typeof Intl.supportedValuesOf === 'function' ? Intl.supportedValuesOf('timeZone') : [];
const NOTIFY = ['notify_weekly_digest', 'notify_favorite_failures', 'notify_approval_requests', 'notify_browser'];

// API tokens.
const tokenForm = useForm<{ name: string; abilities: string[]; expires_in_days: number | null }>({ name: '', abilities: [], expires_in_days: 90 });
const tokenZones = ref<ZoneRef[]>([]);
const newToken = ref<string | null>(null);
const { copy, copied } = useClipboard();
const createToken = () =>
    tokenForm
        .transform((data) => ({ ...data, expires_in_days: data.expires_in_days || null, zone_ids: tokenZones.value.length ? tokenZones.value.map((z) => z.id) : null }))
        .post('/profile/tokens', {
            preserveScroll: true,
            onFlash: (flash) => (newToken.value = (flash.apiToken as string | undefined) ?? null),
            onSuccess: () => {
                tokenForm.reset();
                tokenZones.value = [];
            },
        });
const revokeToken = (token: ApiToken) => {
    if (confirm(trans('Revoke token :name? Clients using it stop working immediately.', { name: token.name }))) {
        router.delete(`/profile/tokens/${token.id}`, { preserveScroll: true });
    }
};

// Favorite zones.
const addFavorite = (zone: ZoneRef) => router.post('/profile/favorites', { zone_id: zone.id }, { preserveScroll: true, only: ['favorites'] });
const removeFavorite = (zone: ZoneRef) => router.delete(`/profile/favorites/${zone.id}`, { preserveScroll: true, only: ['favorites'] });
</script>

<template>
  <Head :title="$t('My profile')" />
  <AppLayout :title="$t('My profile')">
    <div v-if="compliance" class="alert alert-soft alert-warning mb-4 text-sm" role="alert">
      <ShieldAlert class="size-5 shrink-0" :stroke-width="1.5" />
      {{ compliance === 'two_factor_required' ? $t('Your organization requires two-factor authentication. Enable it to keep using the panel.') : $t('Your password expired. Choose a new one to keep using the panel.') }}
    </div>

    <PageTabs v-model="tab" :tabs="TABS" :label="$t('My profile')" />

    <!-- Personal data -->
    <div v-if="tab === 'details'" id="panel-details" role="tabpanel" aria-labelledby="tab-details" class="grid max-w-3xl gap-4">
      <form class="card border-base-300 border" @submit.prevent="saveAccount">
        <div class="card-body gap-3">
          <h2 class="card-title text-base">{{ $t('Account') }}</h2>
          <FormField id="name" :label="$t('Name')" :error="account.errors.name">
            <input id="name" v-model="account.name" class="input w-full" required autocomplete="name" />
          </FormField>
          <FormField id="email" :label="$t('E-mail')" :error="account.errors.email">
            <input id="email" v-model="account.email" type="email" class="input w-full" required autocomplete="email" />
          </FormField>
          <p class="text-base-content/60 text-xs">
            {{ $t('Authentication method') }}: {{ $t(`auth_method.${profile.auth_method}`) }}
            <template v-if="profile.teams.length"> · {{ $t('Teams') }}: {{ profile.teams.join(', ') }}</template>
          </p>
          <div><button class="btn btn-primary btn-sm" :disabled="account.processing">{{ $t('Save') }}</button></div>
        </div>
      </form>
      <form class="card border-base-300 border" @submit.prevent="saveDetails">
        <div class="card-body gap-3">
          <h2 class="card-title text-base">{{ $t('Contact') }}</h2>
          <div class="grid gap-3 sm:grid-cols-2">
            <FormField id="phone" :label="$t('Phone')" :error="details.errors.phone">
              <input id="phone" v-model="details.phone" type="tel" class="input w-full" maxlength="40" autocomplete="tel" />
            </FormField>
            <FormField id="job_title" :label="$t('Job title')" :error="details.errors.job_title">
              <input id="job_title" v-model="details.job_title" class="input w-full" maxlength="100" />
            </FormField>
          </div>
          <FormField id="alternate_email" :label="$t('Alternate e-mail')" :error="details.errors.alternate_email">
            <input id="alternate_email" v-model="details.alternate_email" type="email" class="input w-full" />
          </FormField>
          <div><button class="btn btn-primary btn-sm" :disabled="details.processing">{{ $t('Save') }}</button></div>
        </div>
      </form>
    </div>

    <!-- Security -->
    <div v-else-if="tab === 'security'" id="panel-security" role="tabpanel" aria-labelledby="tab-security" class="grid max-w-3xl gap-4">
      <form v-if="profile.auth_method === 'password'" class="card border-base-300 border" @submit.prevent="savePassword">
        <div class="card-body gap-3">
          <h2 class="card-title text-base">{{ $t('Password') }}</h2>
          <p class="text-base-content/60 text-xs">
            {{ $t('At least :min characters.', { min: String(passwordPolicy.min_length) }) }}
            <template v-if="passwordPolicy.history"> {{ $t('Cannot repeat the last :count passwords.', { count: String(passwordPolicy.history) }) }}</template>
            <template v-if="passwordPolicy.expiry_days"> {{ $t('Expires every :days days.', { days: String(passwordPolicy.expiry_days) }) }}</template>
            <template v-if="passwordPolicy.uncompromised"> {{ $t('Leaked passwords are refused.') }}</template>
            <template v-if="profile.password_changed_at"> {{ $t('Last changed :date.', { date: date(profile.password_changed_at) }) }}</template>
          </p>
          <FormField id="current_password" :label="$t('Current password')" :error="password.errors.current_password">
            <input id="current_password" v-model="password.current_password" type="password" class="input w-full" autocomplete="current-password" />
          </FormField>
          <FormField id="new_password" :label="$t('New password')" :error="password.errors.password">
            <input id="new_password" v-model="password.password" type="password" class="input w-full" autocomplete="new-password" :minlength="passwordPolicy.min_length" />
          </FormField>
          <FormField id="password_confirmation" :label="$t('Confirm new password')">
            <input id="password_confirmation" v-model="password.password_confirmation" type="password" class="input w-full" autocomplete="new-password" />
          </FormField>
          <div><button class="btn btn-primary btn-sm" :disabled="password.processing">{{ $t('Save password') }}</button></div>
        </div>
      </form>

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
              <div class="mt-2 flex gap-2">
                <button type="button" class="btn btn-text btn-xs" @click="copy(recoveryCodes.join('\n'))"><Copy class="size-3.5" :stroke-width="1.5" /> {{ $t('Copy') }}</button>
                <button type="button" class="btn btn-text btn-xs" @click="downloadCodes">{{ $t('Download') }}</button>
              </div>
            </div>
            <div class="flex flex-wrap gap-2">
              <button class="btn btn-soft btn-sm" @click="loadRecoveryCodes">{{ $t('Show recovery codes') }}</button>
              <button class="btn btn-soft btn-error btn-sm" @click="disable2fa">{{ $t('Disable') }}</button>
            </div>
          </template>
          <template v-else-if="qrSvg">
            <p class="text-sm">{{ $t('Scan the QR code with your authenticator app and enter the code to confirm.') }}</p>
            <div class="w-fit rounded-lg bg-white p-3" v-html="qrSvg" />
            <form class="flex items-end gap-2" @submit.prevent="confirmTotp">
              <FormField id="totp" :label="$t('Code')" :error="confirm2fa.errors.code">
                <input id="totp" v-model="confirm2fa.code" inputmode="numeric" class="input w-40 font-mono" autocomplete="one-time-code" />
              </FormField>
              <button class="btn btn-primary btn-sm" :disabled="confirm2fa.processing">{{ $t('Confirm') }}</button>
            </form>
          </template>
          <div v-else>
            <p class="text-base-content/60 mb-3 text-sm">{{ $t('Protect your account with a code from an authenticator app.') }}</p>
            <button class="btn btn-primary btn-sm" @click="enable2fa">{{ $t('Enable') }}</button>
          </div>
        </div>
      </section>

      <section class="card border-base-300 border">
        <div class="card-body gap-3">
          <h2 class="card-title text-base"><KeyRound class="size-5" :stroke-width="1.5" /> {{ $t('Security keys') }}</h2>
          <p class="text-base-content/60 text-sm">{{ $t('A security key works as the second factor, after the password.') }}</p>
          <ul class="divide-base-300 divide-y">
            <li v-for="key in securityKeys" :key="key.id" class="flex items-center gap-2 py-2 text-sm">
              <span class="min-w-0 flex-1 truncate">{{ key.name }}<span v-if="key.authenticator" class="text-base-content/60"> · {{ key.authenticator }}</span></span>
              <span class="text-base-content/50 text-xs">{{ $t('Last used') }}: {{ key.last_used_at ? date(key.last_used_at) : $t('Never') }}</span>
              <span class="text-base-content/50 text-xs">{{ date(key.created_at) }}</span>
              <button type="button" class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Remove')" @click="removeKey(key)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
            </li>
            <li v-if="!securityKeys.length" class="text-base-content/60 py-3 text-sm">{{ $t('No security keys yet.') }}</li>
          </ul>
          <p v-if="!webAuthnSupported()" class="text-base-content/60 text-xs">{{ $t('This browser does not support security keys.') }}</p>
          <form v-else class="flex flex-wrap items-end gap-2" @submit.prevent="addKey">
            <FormField id="key_alias" :label="$t('Name (optional)')">
              <input id="key_alias" v-model="keyAlias" class="input input-sm w-56" maxlength="100" />
            </FormField>
            <button class="btn btn-soft btn-sm" :disabled="keyBusy">
              <span v-if="keyBusy" class="loading loading-spinner loading-xs" aria-hidden="true" />
              <Plus v-else class="size-4" :stroke-width="1.5" /> {{ $t('Add security key') }}
            </button>
          </form>
          <p v-if="keyError" class="text-error text-sm" role="alert">{{ keyError }}</p>
        </div>
      </section>

      <form class="card border-base-300 border" @submit.prevent="saveAlerts">
        <div class="card-body gap-3">
          <h2 class="card-title text-base">{{ $t('Security alerts') }}</h2>
          <label class="flex items-center gap-2 text-sm"><input v-model="alerts.security_alerts" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('pref.security_alerts') }}</label>
          <label class="flex items-center gap-2 text-sm"><input v-model="alerts.two_factor_new_device_only" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('pref.two_factor_new_device_only') }}</label>
          <div><button class="btn btn-primary btn-sm" :disabled="alerts.processing">{{ $t('Save') }}</button></div>
        </div>
      </form>

      <section class="card border-base-300 border">
        <div class="card-body gap-3">
          <h2 class="card-title text-base">{{ $t('Sessions') }}</h2>
          <SessionList :sessions="sessions" base="/profile/sessions" />
        </div>
      </section>
    </div>

    <!-- Preferences -->
    <form v-else-if="tab === 'preferences'" id="panel-preferences" role="tabpanel" aria-labelledby="tab-preferences" class="card border-base-300 max-w-3xl border" @submit.prevent="savePrefs">
      <div class="card-body gap-3">
        <div class="grid gap-3 sm:grid-cols-2">
          <FormField id="p-theme" :label="$t('Theme')" :error="prefs.errors.theme">
            <select id="p-theme" v-model="prefs.theme" class="select w-full">
              <option :value="null">{{ $t('Organization default') }}</option>
              <option v-for="t in ['light', 'dark', 'system']" :key="t" :value="t">{{ $t(`setting.default_theme.${t}`) }}</option>
            </select>
          </FormField>
          <FormField id="p-density" :label="$t('Density')" :error="prefs.errors.density">
            <select id="p-density" v-model="prefs.density" class="select w-full">
              <option value="comfortable">{{ $t('Comfortable') }}</option>
              <option value="compact">{{ $t('Compact') }}</option>
            </select>
          </FormField>
          <FormField id="p-home" :label="$t('Home screen')" :error="prefs.errors.home">
            <input id="p-home" v-model="prefs.home" class="input w-full font-mono" pattern="/[A-Za-z0-9/_\-]*" />
          </FormField>
          <FormField id="p-rows" :label="$t('Rows per page')" :error="prefs.errors.rows_per_page">
            <select id="p-rows" v-model.number="prefs.rows_per_page" class="select w-full">
              <option v-for="n in [25, 50, 100, 200]" :key="n" :value="n">{{ n }}</option>
            </select>
          </FormField>
          <FormField id="p-locale" :label="$t('Language')" :error="prefs.errors.locale">
            <select id="p-locale" v-model="prefs.locale" class="select w-full">
              <option :value="null">{{ $t('Organization default') }}</option>
              <option value="pt_BR">{{ $t('setting.locale.pt_BR') }}</option>
              <option value="en">{{ $t('setting.locale.en') }}</option>
            </select>
          </FormField>
          <FormField id="p-tz" :label="$t('Time zone')" :error="prefs.errors.timezone">
            <input id="p-tz" v-model="prefs.timezone" class="input w-full" list="p-timezones" :placeholder="$t('Organization default')" autocomplete="off" />
            <datalist id="p-timezones"><option v-for="tz in timezones" :key="tz" :value="tz" /></datalist>
          </FormField>
          <FormField id="p-date" :label="$t('Date format')" :error="prefs.errors.date_format">
            <input id="p-date" v-model="prefs.date_format" class="input w-full font-mono" maxlength="40" />
          </FormField>
        </div>
        <fieldset>
          <legend class="mb-2 text-sm">{{ $t('Personal notifications') }}</legend>
          <div class="grid gap-2 sm:grid-cols-2">
            <label v-for="key in NOTIFY" :key="key" class="flex items-center gap-2 text-sm">
              <input v-model="prefs[key]" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t(`pref.${key}`) }}
            </label>
          </div>
        </fieldset>
        <div><button class="btn btn-primary btn-sm" :disabled="prefs.processing">{{ $t('Save') }}</button></div>
      </div>
    </form>

    <!-- API tokens -->
    <section v-else-if="tab === 'api-tokens'" id="panel-api-tokens" role="tabpanel" aria-labelledby="tab-api-tokens" class="card border-base-300 max-w-4xl border">
      <div class="card-body gap-3">
        <p class="text-base-content/60 text-sm">{{ $t('Personal tokens for the CLI, Terraform and CI/CD (API v1).') }}</p>
        <p v-if="!apiTokensAllowed" class="alert alert-soft alert-warning text-sm">{{ $t('API tokens are disabled for this account.') }}</p>

        <div v-if="newToken" class="bg-base-200 space-y-2 rounded-lg p-3">
          <p class="text-sm">{{ $t('Copy the token now. It is shown only once.') }}</p>
          <div class="flex items-center gap-2">
            <code class="min-w-0 flex-1 break-all font-mono text-sm">{{ newToken }}</code>
            <button type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Copy')" @click="copy(newToken)"><Copy class="size-4" :stroke-width="1.5" /></button>
          </div>
          <p v-if="copied" class="text-success text-xs" role="status">{{ $t('Copied.') }}</p>
        </div>

        <form v-if="apiTokensAllowed && apiAbilities.length" class="grid gap-3" @submit.prevent="createToken">
          <div class="grid gap-3 sm:grid-cols-2">
            <FormField id="token_name" :label="$t('Token name')" :error="tokenForm.errors.name">
              <input id="token_name" v-model="tokenForm.name" class="input w-full" maxlength="100" required />
            </FormField>
            <FormField id="token_expires" :label="$t('Expires in (days, optional)')" :error="tokenForm.errors.expires_in_days">
              <input id="token_expires" v-model.number="tokenForm.expires_in_days" type="number" min="1" max="3650" class="input w-40" />
            </FormField>
          </div>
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
          <ZonePicker :label="$t('Zones (empty = all zones you can access)')" :selected="tokenZones" @pick="(z) => tokenZones.push(z)" @remove="(z) => (tokenZones = tokenZones.filter((x) => x.id !== z.id))" />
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
                <th>{{ $t('Zones') }}</th>
                <th>{{ $t('Last used') }}</th>
                <th>{{ $t('Expires') }}</th>
                <th><span class="sr-only">{{ $t('Actions') }}</span></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="token in apiTokens" :key="token.id">
                <td>{{ token.name }}</td>
                <td class="font-mono text-xs">{{ token.abilities.join(', ') }}</td>
                <td class="text-xs">{{ token.zone_ids ? token.zone_ids.length : $t('All') }}</td>
                <td class="text-sm">{{ date(token.last_used_at) }}</td>
                <td class="text-sm">{{ token.expires_at ? date(token.expires_at) : $t('Never') }}</td>
                <td class="text-end">
                  <button type="button" class="btn btn-text btn-error btn-sm btn-square" :aria-label="$t('Revoke')" @click="revokeToken(token)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
                </td>
              </tr>
              <tr v-if="!apiTokens.length">
                <td colspan="6" class="text-base-content/60 py-6 text-center">{{ $t('No API tokens yet.') }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- Favorite zones -->
    <section v-else-if="tab === 'favorites'" id="panel-favorites" role="tabpanel" aria-labelledby="tab-favorites" class="card border-base-300 max-w-3xl border">
      <div class="card-body gap-3">
        <ul class="divide-base-300 divide-y">
          <li v-for="zone in favorites" :key="zone.id" class="flex items-center gap-2 py-2">
            <Star class="text-warning size-4" :stroke-width="1.5" aria-hidden="true" />
            <Link :href="`/zones/${zone.id}`" class="hover:text-primary min-w-0 flex-1 truncate font-mono text-sm">{{ zone.name }}</Link>
            <button type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('Remove :name', { name: zone.name })" @click="removeFavorite(zone)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
          </li>
          <li v-if="!favorites.length" class="text-base-content/60 py-4 text-center text-sm">{{ $t('No favorite zones yet.') }}</li>
        </ul>
        <ZonePicker :label="$t('Add a favorite zone')" :selected="favorites" no-chips @pick="addFavorite" />
      </div>
    </section>

    <section v-else id="panel-activity" role="tabpanel" aria-labelledby="tab-activity" class="card border-base-300 max-w-4xl border">
      <div class="card-body"><ActivityList :entries="activity" /></div>
    </section>
  </AppLayout>
</template>
