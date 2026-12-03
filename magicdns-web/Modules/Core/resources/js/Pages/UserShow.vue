<script setup lang="ts">
import { Head, Link, router } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { ArrowLeft, Ban, KeyRound, Mail, Pencil, RotateCcw, ShieldOff, Trash2 } from 'lucide-vue-next';
import { ref } from 'vue';
import PageTabs from '@/Components/PageTabs.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import ActivityList, { type ActivityEntry } from '../Components/ActivityList.vue';
import SessionList, { type PanelSession } from '../Components/SessionList.vue';
import UserForm, { type EditableUser } from '../Components/UserForm.vue';

interface ShownUser extends EditableUser {
    status: 'active' | 'invited' | 'suspended';
    invited_at: string | null;
    last_login_at: string | null;
    two_factor_enabled: boolean;
    security_keys: number;
}
interface AccessRow { id: string; event: string; result: 'success' | 'failure'; ip: string | null; network: string; country: string | null; user_agent: string | null; created_at: string }
interface TokenRow { id: string; name: string; abilities: string[]; zone_ids: string[] | null; last_used_at: string | null; expires_at: string | null }

const props = defineProps<{
    user: ShownUser;
    summary: { logins_30d: number; failed_30d: number; changes_30d: number };
    zones: { direct: { id: string; name: string }[]; teams: { id: string; name: string; role: string; scopes: { scope_type: string }[] }[] };
    sessions: PanelSession[];
    tokens: TokenRow[];
    access: AccessRow[];
    activity: ActivityEntry[];
    roles: string[];
    authMethods: string[];
}>();

const tab = ref('overview');
const TABS = [
    { key: 'overview', label: 'Overview' },
    { key: 'access', label: 'Access & security' },
    { key: 'zones', label: 'Zones & permissions' },
    { key: 'sessions', label: 'Sessions & tokens' },
    { key: 'activity', label: 'Activity' },
];
const userForm = ref<InstanceType<typeof UserForm> | null>(null);

const statusClass: Record<string, string> = { active: 'badge-success', invited: 'badge-info', suspended: 'badge-warning' };
const date = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '—');
const revokeToken = (token: TokenRow) => {
    if (confirm(trans('Revoke token :name? Clients using it stop working immediately.', { name: token.name }))) router.delete(`/users/${props.user.id}/tokens/${token.id}`, { preserveScroll: true });
};
const act = (action: string, question: string) => {
    if (confirm(trans(question, { name: props.user.name }))) router.post(`/users/${props.user.id}/${action}`, {}, { preserveScroll: true });
};
const scopeCounts = (scopes: { scope_type: string }[]) =>
    Object.entries(scopes.reduce<Record<string, number>>((acc, s) => ({ ...acc, [s.scope_type]: (acc[s.scope_type] ?? 0) + 1 }), {}));
</script>

<template>
  <Head :title="user.name" />
  <AppLayout :title="$t('Users & Access')">
    <Link href="/users" class="btn btn-text btn-sm mb-3"><ArrowLeft class="size-4" :stroke-width="1.5" /> {{ $t('Users') }}</Link>

    <section class="card border-base-300 mb-4 border">
      <div class="card-body flex-row flex-wrap items-center gap-4">
        <div class="min-w-0 flex-1">
          <h2 class="truncate text-lg font-semibold">{{ user.name }}</h2>
          <p class="text-base-content/60 truncate text-sm">{{ user.email }}<span v-if="user.job_title"> · {{ user.job_title }}</span></p>
          <div class="mt-2 flex flex-wrap gap-1">
            <span class="badge badge-soft badge-primary badge-sm">{{ user.role ? $t(`role.${user.role}`) : $t('No global role') }}</span>
            <span class="badge badge-soft badge-sm" :class="statusClass[user.status]">{{ $t(`user.status.${user.status}`) }}</span>
            <span class="badge badge-soft badge-sm">{{ $t(`auth_method.${user.auth_method}`) }}</span>
          </div>
        </div>
        <div class="flex flex-wrap gap-1">
          <button class="btn btn-primary btn-sm" @click="userForm?.open(user, zones.direct)"><Pencil class="size-4" :stroke-width="1.5" /> {{ $t('Edit') }}</button>
          <button v-if="user.status === 'invited'" class="btn btn-soft btn-sm" @click="act('invite', 'Resend the invitation to :name?')"><Mail class="size-4" :stroke-width="1.5" /> {{ $t('Resend invitation') }}</button>
          <button v-if="user.status === 'active'" class="btn btn-soft btn-warning btn-sm" @click="act('suspend', 'Suspend :name? Their sessions end and their tokens stop working.')">
            <Ban class="size-4" :stroke-width="1.5" /> {{ $t('Suspend') }}
          </button>
          <button v-if="user.status === 'suspended'" class="btn btn-soft btn-sm" @click="act('reactivate', 'Reactivate :name?')"><RotateCcw class="size-4" :stroke-width="1.5" /> {{ $t('Reactivate') }}</button>
        </div>
      </div>
    </section>

    <PageTabs v-model="tab" :tabs="TABS" :label="user.name" />

    <div v-if="tab === 'overview'" id="panel-overview" role="tabpanel" aria-labelledby="tab-overview" class="grid gap-4 sm:grid-cols-3">
      <div v-for="(value, key) in summary" :key="key" class="card border-base-300 border">
        <div class="card-body gap-1 p-4">
          <span class="text-base-content/60 text-xs">{{ $t(`user.summary.${key}`) }}</span>
          <span class="font-mono text-2xl">{{ value }}</span>
        </div>
      </div>
      <dl class="card border-base-300 grid gap-2 border p-4 text-sm sm:col-span-3 sm:grid-cols-2">
        <div><dt class="text-base-content/60 text-xs">{{ $t('Last sign-in') }}</dt><dd>{{ date(user.last_login_at) }}</dd></div>
        <div><dt class="text-base-content/60 text-xs">{{ $t('Phone') }}</dt><dd>{{ user.phone || '—' }}</dd></div>
        <div v-if="user.invited_at"><dt class="text-base-content/60 text-xs">{{ $t('Invited at') }}</dt><dd>{{ date(user.invited_at) }}</dd></div>
        <div><dt class="text-base-content/60 text-xs">{{ $t('Access expires') }}</dt><dd>{{ user.access_expires_at ? date(user.access_expires_at) : $t('Never') }}</dd></div>
      </dl>
    </div>

    <div v-else-if="tab === 'access'" id="panel-access" role="tabpanel" aria-labelledby="tab-access" class="grid gap-4">
      <section class="card border-base-300 border">
        <div class="card-body gap-3">
          <h3 class="card-title text-base">{{ $t('Security') }}</h3>
          <ul class="grid gap-2 text-sm sm:grid-cols-2">
            <li>{{ $t('Two-factor authentication') }}: <strong>{{ user.two_factor_enabled ? $t('Enabled') : $t('Disabled') }}</strong></li>
            <li>{{ $t('Security keys') }}: <strong class="font-mono">{{ user.security_keys }}</strong></li>
            <li v-for="flag in ['require_two_factor', 'allow_api_tokens', 'restrict_to_networks', 'emergency_access'] as const" :key="flag">
              {{ $t(`user.flag.${flag}`) }}: <strong>{{ user[flag] ? $t('Yes') : $t('No') }}</strong>
            </li>
          </ul>
          <div class="flex flex-wrap gap-2">
            <button v-if="user.status === 'active' && user.auth_method === 'password'" class="btn btn-soft btn-sm" @click="act('reset-password', 'Send a password reset link to :name?')">
              <KeyRound class="size-4" :stroke-width="1.5" /> {{ $t('Reset password') }}
            </button>
            <button v-if="user.two_factor_enabled" class="btn btn-soft btn-sm" @click="act('reset-two-factor', 'Reset the two-factor authentication of :name?')">
              <ShieldOff class="size-4" :stroke-width="1.5" /> {{ $t('Reset 2FA') }}
            </button>
          </div>
        </div>
      </section>
      <section class="card border-base-300 overflow-x-auto border">
        <table class="table-sm table">
          <caption class="p-3 text-left text-sm font-medium">{{ $t('Access history') }}</caption>
          <thead>
            <tr><th>{{ $t('When') }}</th><th>{{ $t('Event') }}</th><th>{{ $t('Result') }}</th><th>IP</th><th>{{ $t('Network') }}</th></tr>
          </thead>
          <tbody>
            <tr v-for="a in access" :key="a.id">
              <td class="whitespace-nowrap text-xs">{{ date(a.created_at) }}</td>
              <td>{{ $t(`login.event.${a.event}`) }}</td>
              <td><span class="badge badge-soft badge-sm" :class="a.result === 'success' ? 'badge-success' : 'badge-error'">{{ a.result === 'success' ? $t('Success') : $t('Failure') }}</span></td>
              <td class="font-mono text-xs">{{ a.ip ?? '—' }}</td>
              <td class="text-xs">{{ $t(`network.${a.network}`) }}<span v-if="a.country"> · {{ a.country }}</span></td>
            </tr>
            <tr v-if="!access.length"><td colspan="5" class="text-base-content/60 py-6 text-center">{{ $t('No sign-ins yet.') }}</td></tr>
          </tbody>
        </table>
      </section>
    </div>

    <div v-else-if="tab === 'zones'" id="panel-zones" role="tabpanel" aria-labelledby="tab-zones" class="grid gap-4 md:grid-cols-2">
      <section class="card border-base-300 border">
        <div class="card-body gap-2">
          <h3 class="card-title text-base">{{ $t('Direct') }}</h3>
          <p v-if="!user.restrict_zones" class="text-sm">{{ $t('Every zone the role allows.') }}</p>
          <ul v-else class="flex flex-wrap gap-1">
            <li v-for="z in zones.direct" :key="z.id" class="badge badge-soft font-mono">{{ z.name }}</li>
            <li v-if="!zones.direct.length" class="text-base-content/60 text-sm">{{ $t('No zones selected.') }}</li>
          </ul>
        </div>
      </section>
      <section class="card border-base-300 border">
        <div class="card-body gap-2">
          <h3 class="card-title text-base">{{ $t('Through teams') }}</h3>
          <ul class="space-y-2 text-sm">
            <li v-for="t in zones.teams" :key="t.id">
              <span class="font-medium">{{ t.name }}</span> · {{ $t(`role.${t.role}`) }}
              <span class="text-base-content/60 block text-xs">
                <template v-if="t.scopes.length">
                  <span v-for="[type, count] in scopeCounts(t.scopes)" :key="type" class="me-2">{{ $t(`scope.${type}`) }}: {{ count }}</span>
                </template>
                <template v-else>{{ $t('No scope') }}</template>
              </span>
            </li>
            <li v-if="!zones.teams.length" class="text-base-content/60">{{ $t('Not a member of any team.') }}</li>
          </ul>
        </div>
      </section>
    </div>

    <div v-else-if="tab === 'sessions'" id="panel-sessions" role="tabpanel" aria-labelledby="tab-sessions" class="grid gap-4">
      <section class="card border-base-300 border">
        <div class="card-body gap-3">
          <h3 class="card-title text-base">{{ $t('Sessions') }}</h3>
          <SessionList :sessions="sessions" :base="`/users/${user.id}/sessions`" />
        </div>
      </section>
      <section class="card border-base-300 overflow-x-auto border">
        <table class="table-sm table">
          <caption class="p-3 text-left text-sm font-medium">{{ $t('API tokens') }}</caption>
          <thead><tr><th>{{ $t('Name') }}</th><th>{{ $t('Abilities') }}</th><th>{{ $t('Zones') }}</th><th>{{ $t('Last used') }}</th><th>{{ $t('Expires') }}</th><th><span class="sr-only">{{ $t('Actions') }}</span></th></tr></thead>
          <tbody>
            <tr v-for="t in tokens" :key="t.id">
              <td>{{ t.name }}</td>
              <td class="font-mono text-xs">{{ t.abilities.join(', ') }}</td>
              <td class="text-xs">{{ t.zone_ids ? t.zone_ids.length : $t('All') }}</td>
              <td class="text-xs">{{ date(t.last_used_at) }}</td>
              <td class="text-xs">{{ t.expires_at ? date(t.expires_at) : $t('Never') }}</td>
              <td class="text-end">
                <button type="button" class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Revoke')" :title="$t('Revoke')" @click="revokeToken(t)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
              </td>
            </tr>
            <tr v-if="!tokens.length"><td colspan="6" class="text-base-content/60 py-6 text-center">{{ $t('No API tokens yet.') }}</td></tr>
          </tbody>
        </table>
      </section>
    </div>

    <section v-else id="panel-activity" role="tabpanel" aria-labelledby="tab-activity" class="card border-base-300 border">
      <div class="card-body"><ActivityList :entries="activity" /></div>
    </section>

    <UserForm ref="userForm" :roles="roles" :auth-methods="authMethods" />
  </AppLayout>
</template>
