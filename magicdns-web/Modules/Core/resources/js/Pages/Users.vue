<script setup lang="ts">
import { Head, router, useForm, usePage } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { Pencil, Plus, ShieldCheck, Trash2 } from 'lucide-vue-next';
import { ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import RoleMatrix, { type RoleRow } from '../Components/RoleMatrix.vue';
import type { SharedProps } from '@/types';

interface UserRow {
    id: string;
    name: string;
    email: string;
    role: string | null;
    teams: { name: string; role: string }[];
    two_factor_enabled: boolean;
}

defineProps<{ users: UserRow[]; roles: string[]; roleMatrix: RoleRow[]; permissionsCatalog: string[] }>();

const page = usePage<SharedProps>();
const dialog = ref<HTMLDialogElement | null>(null);
// Command Palette "Users" results land here with ?highlight=<user id>.
const highlight = new URLSearchParams(window.location.search).get('highlight');
const editingId = ref<string | null>(null);
const form = useForm({ name: '', email: '', role: 'viewer' as string | null, password: '' });

const open = (user?: UserRow) => {
    editingId.value = user?.id ?? null;
    form.clearErrors();
    Object.assign(form, user ? { name: user.name, email: user.email, role: user.role, password: '' } : { name: '', email: '', role: 'viewer', password: '' });
    dialog.value?.showModal();
};

const save = () => {
    const options = { preserveScroll: true, onSuccess: () => dialog.value?.close() };
    if (editingId.value) form.put(`/users/${editingId.value}`, options);
    else form.post('/users', options);
};

const remove = (user: UserRow) => {
    if (confirm(trans('Delete user :name?', { name: user.name }))) router.delete(`/users/${user.id}`, { preserveScroll: true });
};
</script>

<template>
  <Head :title="$t('Users')" />
  <AppLayout :title="$t('Users')">
    <div class="mb-4 flex items-center">
      <p v-if="page.props.errors.user" class="text-error text-sm" role="alert">{{ page.props.errors.user }}</p>
      <button class="btn btn-primary btn-sm ml-auto" @click="open()"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('New user') }}</button>
    </div>

    <div class="card border-base-300 overflow-x-auto border">
      <table class="table">
        <thead>
          <tr>
            <th>{{ $t('Name') }}</th>
            <th>{{ $t('E-mail') }}</th>
            <th>{{ $t('Role') }}</th>
            <th>{{ $t('Teams') }}</th>
            <th>MFA</th>
            <th class="w-24" />
          </tr>
        </thead>
        <tbody>
          <tr v-for="user in users" :key="user.id" :class="{ 'bg-primary/10': user.id === highlight }">
            <td>{{ user.name }}</td>
            <td>{{ user.email }}</td>
            <td><span class="badge badge-soft badge-primary badge-sm">{{ user.role ? $t(`role.${user.role}`) : $t('No global role') }}</span></td>
            <td>
              <span v-for="t in user.teams" :key="t.name" class="badge badge-soft badge-sm mb-1 me-1">{{ t.name }} · {{ $t(`role.${t.role}`) }}</span>
              <span v-if="!user.teams.length" class="text-base-content/50">—</span>
            </td>
            <td><ShieldCheck class="size-4" :class="user.two_factor_enabled ? 'text-success' : 'opacity-30'" :stroke-width="1.5" /></td>
            <td class="text-right">
              <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="open(user)"><Pencil class="size-4" :stroke-width="1.5" /></button>
              <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" @click="remove(user)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <RoleMatrix class="mt-6" :roles="roleMatrix" :catalog="permissionsCatalog" />

    <dialog ref="dialog" class="m-auto bg-base-100 text-base-content w-full max-w-md rounded-[13px] p-0 backdrop:bg-black/40">
      <form class="space-y-3 p-5" @submit.prevent="save">
        <h2 class="text-lg font-semibold">{{ editingId ? $t('Edit user') : $t('New user') }}</h2>
        <FormField id="u-name" :label="$t('Name')" :error="form.errors.name">
          <input id="u-name" v-model="form.name" class="input w-full" required />
        </FormField>
        <FormField id="u-email" :label="$t('E-mail')" :error="form.errors.email">
          <input id="u-email" v-model="form.email" type="email" class="input w-full" required />
        </FormField>
        <FormField id="u-role" :label="$t('Role')" :error="form.errors.role">
          <select id="u-role" v-model="form.role" class="select w-full">
            <option :value="null">{{ $t('No global role (teams only)') }}</option>
            <option v-for="r in roles" :key="r" :value="r">{{ $t(`role.${r}`) }}</option>
          </select>
        </FormField>
        <FormField id="u-password" :label="editingId ? $t('New password (optional)') : $t('Password')" :error="form.errors.password">
          <input id="u-password" v-model="form.password" type="password" class="input w-full" autocomplete="new-password" :required="!editingId" minlength="12" />
        </FormField>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
