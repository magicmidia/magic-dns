<script setup lang="ts">
import { Head, Link, router, usePage } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { Ban, Eye, KeyRound, Mail, Pencil, RotateCcw, ShieldCheck, ShieldOff, Trash2, UserPlus } from 'lucide-vue-next';
import { ref } from 'vue';
import PageTabs from '@/Components/PageTabs.vue';
import type { ZoneRef } from '@/Components/ZonePicker.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import RoleMatrix, { type RoleRow } from '../Components/RoleMatrix.vue';
import UserForm, { type EditableUser } from '../Components/UserForm.vue';
import type { SharedProps } from '@/types';

interface UserRow extends EditableUser {
    zones: ZoneRef[];
    teams: { name: string; role: string }[];
    two_factor_enabled: boolean;
    status: 'active' | 'invited' | 'suspended';
    last_login_at: string | null;
}

defineProps<{ users: UserRow[]; roles: string[]; authMethods: string[]; roleMatrix: RoleRow[]; permissionsCatalog: string[] }>();

const page = usePage<SharedProps>();
// M-ADMIN tabs: Users, Roles (description and member count) and Permissions (matrix).
const tab = ref('users');
const TABS = [
    { key: 'users', label: 'Users' },
    { key: 'roles', label: 'Roles' },
    { key: 'permissions', label: 'Permissions' },
];
const userForm = ref<InstanceType<typeof UserForm> | null>(null);
// Command Palette "Users" results land here with ?highlight=<user id>.
const highlight = new URLSearchParams(window.location.search).get('highlight');

const statusClass: Record<string, string> = { active: 'badge-success', invited: 'badge-info', suspended: 'badge-warning' };
const date = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '—');

const act = (user: UserRow, action: string, question: string) => {
    if (confirm(trans(question, { name: user.name }))) router.post(`/users/${user.id}/${action}`, {}, { preserveScroll: true });
};
const remove = (user: UserRow) => {
    const question = user.status === 'invited' ? 'Cancel the invitation of :name?' : 'Delete user :name?';
    if (confirm(trans(question, { name: user.name }))) router.delete(`/users/${user.id}`, { preserveScroll: true });
};
</script>

<template>
  <Head :title="$t('Users')" />
  <AppLayout :title="$t('Users & Access')">
    <nav class="tabs tabs-bordered mb-4" role="tablist" :aria-label="$t('Users & Access')">
      <Link href="/users" role="tab" class="tab tab-active border-primary" aria-selected="true">{{ $t('Users') }}</Link>
      <Link href="/teams" role="tab" class="tab" aria-selected="false">{{ $t('Teams') }}</Link>
    </nav>

    <PageTabs v-model="tab" :tabs="TABS" :label="$t('Users & Access')" />

    <div v-if="tab === 'users'" id="panel-users" role="tabpanel" aria-labelledby="tab-users">
      <div class="mb-4 flex items-center">
        <p v-if="page.props.errors.user" class="text-error text-sm" role="alert">{{ page.props.errors.user }}</p>
        <button class="btn btn-primary btn-sm ml-auto" @click="userForm?.open()"><UserPlus class="size-4" :stroke-width="1.5" /> {{ $t('Invite user') }}</button>
      </div>

      <div class="card border-base-300 overflow-x-auto border">
        <table class="table">
          <thead>
            <tr>
              <th>{{ $t('User') }}</th>
              <th>{{ $t('Role') }}</th>
              <th>{{ $t('Status') }}</th>
              <th>2FA</th>
              <th>{{ $t('Last sign-in') }}</th>
              <th><span class="sr-only">{{ $t('Actions') }}</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="user in users" :key="user.id" :class="{ 'bg-primary/10': user.id === highlight }">
              <td class="min-w-48">
                <Link :href="`/users/${user.id}`" class="hover:text-primary font-medium">{{ user.name }}</Link>
                <span class="text-base-content/60 block text-xs">{{ user.email }}</span>
                <span v-if="user.teams.length" class="mt-1 flex flex-wrap gap-1">
                  <span v-for="t in user.teams" :key="t.name" class="badge badge-soft badge-xs">{{ t.name }} · {{ $t(`role.${t.role}`) }}</span>
                </span>
              </td>
              <td>
                <span class="badge badge-soft badge-primary badge-sm">{{ user.role ? $t(`role.${user.role}`) : $t('No global role') }}</span>
                <span class="text-base-content/60 block pt-1 text-xs">{{ $t(`auth_method.${user.auth_method}`) }}</span>
              </td>
              <td>
                <span class="badge badge-soft badge-sm" :class="statusClass[user.status]">{{ $t(`user.status.${user.status}`) }}</span>
                <span v-if="user.access_expires_at" class="text-base-content/60 block pt-1 text-xs">{{ $t('Expires :date', { date: new Date(user.access_expires_at).toLocaleDateString() }) }}</span>
              </td>
              <td>
                <ShieldCheck class="size-4" :class="user.two_factor_enabled ? 'text-success' : 'opacity-30'" :stroke-width="1.5" :aria-label="user.two_factor_enabled ? $t('Enabled') : $t('Disabled')" />
              </td>
              <td class="whitespace-nowrap text-xs">{{ date(user.last_login_at) }}</td>
              <td class="whitespace-nowrap text-right">
                <Link :href="`/users/${user.id}`" class="btn btn-text btn-xs btn-square" :aria-label="$t('Details')" :title="$t('Details')"><Eye class="size-4" :stroke-width="1.5" /></Link>
                <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" :title="$t('Edit')" @click="userForm?.open(user, user.zones)"><Pencil class="size-4" :stroke-width="1.5" /></button>
                <button v-if="user.status === 'invited'" class="btn btn-text btn-xs btn-square" :aria-label="$t('Resend invitation')" :title="$t('Resend invitation')" @click="act(user, 'invite', 'Resend the invitation to :name?')">
                  <Mail class="size-4" :stroke-width="1.5" />
                </button>
                <button v-if="user.status === 'active'" class="btn btn-text btn-xs btn-square" :aria-label="$t('Suspend')" :title="$t('Suspend')" @click="act(user, 'suspend', 'Suspend :name? Their sessions end and their tokens stop working.')">
                  <Ban class="size-4" :stroke-width="1.5" />
                </button>
                <button v-if="user.status === 'suspended'" class="btn btn-text btn-xs btn-square" :aria-label="$t('Reactivate')" :title="$t('Reactivate')" @click="act(user, 'reactivate', 'Reactivate :name?')">
                  <RotateCcw class="size-4" :stroke-width="1.5" />
                </button>
                <button v-if="user.status === 'active' && user.auth_method === 'password'" class="btn btn-text btn-xs btn-square" :aria-label="$t('Reset password')" :title="$t('Reset password')" @click="act(user, 'reset-password', 'Send a password reset link to :name?')">
                  <KeyRound class="size-4" :stroke-width="1.5" />
                </button>
                <button v-if="user.two_factor_enabled" class="btn btn-text btn-xs btn-square" :aria-label="$t('Reset 2FA')" :title="$t('Reset 2FA')" @click="act(user, 'reset-two-factor', 'Reset the two-factor authentication of :name?')">
                  <ShieldOff class="size-4" :stroke-width="1.5" />
                </button>
                <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" :title="$t('Delete')" @click="remove(user)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
              </td>
            </tr>
            <tr v-if="!users.length">
              <td colspan="6" class="text-base-content/60 py-8 text-center">{{ $t('No users yet.') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <ul v-else-if="tab === 'roles'" id="panel-roles" role="tabpanel" aria-labelledby="tab-roles" class="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
      <li v-for="role in roleMatrix" :key="role.name" class="card border-base-300 border">
        <div class="card-body gap-1 p-4">
          <h3 class="font-medium">{{ $t(`role.${role.name}`) }}</h3>
          <p class="text-base-content/70 text-sm">{{ $t(`role.${role.name}.description`) }}</p>
          <p class="text-base-content/60 text-xs">{{ $t(':count users', { count: String(role.users_count) }) }}</p>
        </div>
      </li>
    </ul>

    <RoleMatrix v-else id="panel-permissions" role="tabpanel" aria-labelledby="tab-permissions" :roles="roleMatrix" :catalog="permissionsCatalog" />

    <UserForm ref="userForm" :roles="roles" :auth-methods="authMethods" />
  </AppLayout>
</template>
