<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { Lock, RotateCcw, Save } from 'lucide-vue-next';
import { reactive, ref, watch } from 'vue';

/** `roleMatrix` row of the Users page (RoleController::props). `editable` false = admin (always everything). */
export interface RoleRow {
    name: string;
    permissions: string[];
    users_count: number;
    editable: boolean;
}

/**
 * Role × permission matrix (docs/16 C27, M-ADMIN): one column per role, one row per permission. Each role is saved on
 * its own with `PUT /roles/{role}/permissions` (the whole list); admin is read-only.
 */
const props = defineProps<{ roles: RoleRow[]; catalog: string[] }>();

const draft = reactive<Record<string, string[]>>({});
watch(
    () => props.roles,
    (roles) => roles.forEach((r) => (draft[r.name] = [...r.permissions])),
    { immediate: true, deep: true },
);

const has = (role: string, permission: string) => draft[role]?.includes(permission) ?? false;
const toggle = (role: RoleRow, permission: string) => {
    if (!role.editable) return;
    draft[role.name] = has(role.name, permission) ? draft[role.name].filter((p) => p !== permission) : [...draft[role.name], permission];
};
const dirty = (role: RoleRow) => [...(draft[role.name] ?? [])].sort().join() !== [...role.permissions].sort().join();

const saving = ref<string | null>(null);
const error = ref<string | null>(null);
const save = (role: RoleRow) => {
    // M-ADMIN: saving the matrix asks first; the change reaches every user of the role at once.
    const added = draft[role.name].filter((p) => !role.permissions.includes(p)).length;
    const removed = role.permissions.filter((p) => !draft[role.name].includes(p)).length;
    const question = trans('Save the permissions of :role? :added added, :removed removed; applies to :users users right away.', {
        role: trans(`role.${role.name}`),
        added: String(added),
        removed: String(removed),
        users: String(role.users_count),
    });
    if (!confirm(question)) return;
    error.value = null;
    saving.value = role.name;
    router.put(`/roles/${role.name}/permissions`, { permissions: draft[role.name] }, {
        preserveScroll: true,
        onError: (errors) => (error.value = errors.role ?? errors.permissions ?? Object.values(errors)[0] ?? null),
        onFinish: () => (saving.value = null),
    });
};
const reset = (role: RoleRow) => (draft[role.name] = [...role.permissions]);
</script>

<template>
  <section class="card border-base-300 border" :aria-label="$t('Permissions by role')">
    <div class="flex flex-wrap items-center gap-2 px-4 pt-4">
      <h2 class="text-sm font-semibold">{{ $t('Permissions by role') }}</h2>
      <p class="text-base-content/60 text-xs">{{ $t('The administrator role always has every permission.') }}</p>
    </div>
    <p v-if="error" class="text-error px-4 pt-2 text-sm" role="alert">{{ error }}</p>
    <div class="overflow-x-auto p-2">
      <table class="table table-sm">
        <thead>
          <tr>
            <th>{{ $t('Permission') }}</th>
            <th v-for="role in roles" :key="role.name" class="text-center">
              <span class="flex items-center justify-center gap-1">
                <Lock v-if="!role.editable" class="size-3.5" :stroke-width="1.5" :aria-label="$t('Read-only')" />
                {{ $t(`role.${role.name}`) }}
              </span>
              <span class="text-base-content/50 block text-[11px] font-normal">{{ $t(':count users', { count: String(role.users_count) }) }}</span>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="permission in catalog" :key="permission">
            <td>
              <span class="block">{{ $t(`permission.${permission}`) }}</span>
              <span class="text-base-content/50 font-mono text-[11px]">{{ permission }}</span>
            </td>
            <td v-for="role in roles" :key="role.name" class="text-center">
              <input
                type="checkbox"
                class="checkbox checkbox-sm"
                :checked="has(role.name, permission)"
                :disabled="!role.editable || saving === role.name"
                :aria-label="`${$t(`role.${role.name}`)} · ${permission}`"
                :data-role="role.name"
                :data-permission="permission"
                @change="toggle(role, permission)"
              />
            </td>
          </tr>
        </tbody>
        <tfoot>
          <tr>
            <td />
            <td v-for="role in roles" :key="role.name" class="text-center">
              <div v-if="role.editable && dirty(role)" class="flex justify-center gap-1">
                <button type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('Discard changes')" @click="reset(role)">
                  <RotateCcw class="size-3.5" :stroke-width="1.5" />
                </button>
                <button type="button" class="btn btn-primary btn-xs" :disabled="saving !== null" :data-save="role.name" @click="save(role)">
                  <Save class="size-3.5" :stroke-width="1.5" /> {{ $t('Save') }}
                </button>
              </div>
            </td>
          </tr>
        </tfoot>
      </table>
    </div>
  </section>
</template>
