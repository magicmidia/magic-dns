<script setup lang="ts">
import { Head, Link, router, useForm } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { Pencil, Plus, Trash2, X } from 'lucide-vue-next';
import { computed, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import AppLayout from '@/Layouts/AppLayout.vue';

interface Member {
    user_id: string;
    name?: string;
    role: string;
}

interface Scope {
    type: 'cluster' | 'zone';
    id: string;
    name?: string;
}

interface TeamRow {
    id: string;
    name: string;
    description: string | null;
    members: Member[];
    scopes: Scope[];
}

interface Option {
    id: string;
    name: string;
}

const props = defineProps<{
    teams: TeamRow[];
    users: (Option & { email: string })[];
    clusters: Option[];
    zones: Option[];
    roles: string[];
}>();

const dialog = ref<HTMLDialogElement | null>(null);
const editingId = ref<string | null>(null);
const form = useForm({ name: '', description: '', members: [] as Member[], scopes: [] as Scope[] });
const clusterIds = ref<string[]>([]);
const zoneIds = ref<string[]>([]);
const zoneFilter = ref('');
const newMember = ref('');

const userName = (id: string) => props.users.find((u) => u.id === id)?.name ?? id;
const availableUsers = computed(() => props.users.filter((u) => !form.members.some((m) => m.user_id === u.id)));
// Rendering thousands of checkboxes freezes the dialog: the selected zones plus at most ZONE_LIMIT matches.
// shortcut: the whole zone list still comes in one prop; move to a search endpoint when parks reach ~50k zones.
const ZONE_LIMIT = 200;
const matchingZones = computed(() => {
    const q = zoneFilter.value.trim().toLowerCase();
    return props.zones.filter((z) => !zoneIds.value.includes(z.id) && (!q || z.name.includes(q)));
});
const filteredZones = computed(() => {
    const shown = new Set(matchingZones.value.slice(0, ZONE_LIMIT).map((z) => z.id));
    return props.zones.filter((z) => shown.has(z.id) || zoneIds.value.includes(z.id));
});

const open = (team?: TeamRow) => {
    editingId.value = team?.id ?? null;
    form.clearErrors();
    form.name = team?.name ?? '';
    form.description = team?.description ?? '';
    form.members = team ? team.members.map((m) => ({ user_id: m.user_id, role: m.role })) : [];
    clusterIds.value = team ? team.scopes.filter((s) => s.type === 'cluster').map((s) => s.id) : [];
    zoneIds.value = team ? team.scopes.filter((s) => s.type === 'zone').map((s) => s.id) : [];
    zoneFilter.value = '';
    newMember.value = '';
    dialog.value?.showModal();
};

const addMember = () => {
    if (!newMember.value) return;
    form.members.push({ user_id: newMember.value, role: 'viewer' });
    newMember.value = '';
};

const save = () => {
    form.scopes = [
        ...clusterIds.value.map((id): Scope => ({ type: 'cluster', id })),
        ...zoneIds.value.map((id): Scope => ({ type: 'zone', id })),
    ];
    const options = { preserveScroll: true, onSuccess: () => dialog.value?.close() };
    if (editingId.value) form.put(`/teams/${editingId.value}`, options);
    else form.post('/teams', options);
};

const remove = (team: TeamRow) => {
    if (confirm(trans('Delete team :name?', { name: team.name }))) router.delete(`/teams/${team.id}`, { preserveScroll: true });
};
</script>

<template>
  <Head :title="$t('Teams')" />
  <AppLayout :title="$t('Users & Access')">
    <nav class="tabs tabs-bordered mb-4" role="tablist" :aria-label="$t('Users & Access')">
      <Link href="/users" role="tab" class="tab" aria-selected="false">{{ $t('Users') }}</Link>
      <Link href="/teams" role="tab" class="tab tab-active border-primary" aria-selected="true">{{ $t('Teams') }}</Link>
    </nav>
    <div class="mb-4 flex items-center gap-3">
      <p class="text-base-content/70 text-sm">{{ $t('A team role applies only to the clusters and zones in the team scope.') }}</p>
      <button class="btn btn-primary btn-sm ml-auto shrink-0" @click="open()"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('New team') }}</button>
    </div>

    <div class="card border-base-300 overflow-x-auto border">
      <table class="table">
        <thead>
          <tr>
            <th>{{ $t('Name') }}</th>
            <th>{{ $t('Members') }}</th>
            <th>{{ $t('Scope') }}</th>
            <th class="w-24" />
          </tr>
        </thead>
        <tbody>
          <tr v-for="team in teams" :key="team.id">
            <td>
              <p class="font-medium">{{ team.name }}</p>
              <p v-if="team.description" class="text-base-content/60 text-xs">{{ team.description }}</p>
            </td>
            <td>
              <span v-for="m in team.members" :key="m.user_id" class="badge badge-soft badge-sm mb-1 me-1">{{ m.name }} · {{ $t(`role.${m.role}`) }}</span>
              <span v-if="!team.members.length" class="text-base-content/50">—</span>
            </td>
            <td>
              <span
                v-for="s in team.scopes"
                :key="s.type + s.id"
                class="badge badge-sm mb-1 me-1"
                :class="s.type === 'cluster' ? 'badge-soft badge-primary' : 'badge-outline font-mono'"
              >{{ s.type === 'cluster' ? $t('Cluster') + ': ' : '' }}{{ s.name }}</span>
            </td>
            <td class="text-right">
              <button class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="open(team)"><Pencil class="size-4" :stroke-width="1.5" /></button>
              <button class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Delete')" @click="remove(team)"><Trash2 class="size-4" :stroke-width="1.5" /></button>
            </td>
          </tr>
          <tr v-if="!teams.length">
            <td colspan="4" class="text-base-content/60">{{ $t('No teams yet.') }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <dialog ref="dialog" class="m-auto bg-base-100 text-base-content w-full max-w-2xl rounded-[13px] p-0 backdrop:bg-black/40">
      <form class="space-y-4 p-5" @submit.prevent="save">
        <h2 class="text-lg font-semibold">{{ editingId ? $t('Edit team') : $t('New team') }}</h2>
        <FormField id="t-name" :label="$t('Name')" :error="form.errors.name">
          <input id="t-name" v-model="form.name" class="input w-full" required maxlength="100" />
        </FormField>
        <FormField id="t-description" :label="$t('Description')" :error="form.errors.description">
          <input id="t-description" v-model="form.description" class="input w-full" maxlength="1000" />
        </FormField>

        <fieldset>
          <legend class="label-text mb-1 text-sm">{{ $t('Members') }}</legend>
          <ul class="mb-2 space-y-1">
            <li v-for="(m, i) in form.members" :key="m.user_id" class="flex items-center gap-2">
              <span class="flex-1 truncate text-sm">{{ userName(m.user_id) }}</span>
              <select v-model="m.role" class="select select-sm w-40" :aria-label="$t('Role')">
                <option v-for="r in roles" :key="r" :value="r">{{ $t(`role.${r}`) }}</option>
              </select>
              <button type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('Remove')" @click="form.members.splice(i, 1)">
                <X class="size-4" :stroke-width="1.5" />
              </button>
            </li>
          </ul>
          <div class="flex gap-2">
            <select v-model="newMember" class="select select-sm flex-1" :aria-label="$t('Add member')">
              <option value="">{{ $t('Add member…') }}</option>
              <option v-for="u in availableUsers" :key="u.id" :value="u.id">{{ u.name }} ({{ u.email }})</option>
            </select>
            <button type="button" class="btn btn-soft btn-sm" :disabled="!newMember" @click="addMember">{{ $t('Add') }}</button>
          </div>
          <p v-if="form.errors.members" class="text-error mt-1 text-xs" role="alert">{{ form.errors.members }}</p>
        </fieldset>

        <fieldset>
          <legend class="label-text mb-1 text-sm">{{ $t('Scope') }}</legend>
          <div class="grid gap-3 sm:grid-cols-2">
            <div>
              <p class="text-base-content/60 mb-1 text-xs">{{ $t('Clusters (their nodes and the zones they serve)') }}</p>
              <div class="border-base-300 max-h-52 space-y-1 overflow-y-auto rounded-lg border p-2">
                <label v-for="c in clusters" :key="c.id" class="flex items-center gap-2 text-sm">
                  <input v-model="clusterIds" type="checkbox" class="checkbox checkbox-sm" :value="c.id" /> {{ c.name }}
                </label>
                <p v-if="!clusters.length" class="text-base-content/50 text-xs">{{ $t('No clusters yet.') }}</p>
              </div>
            </div>
            <div>
              <p class="text-base-content/60 mb-1 text-xs">{{ $t('Zones') }}</p>
              <input v-model="zoneFilter" class="input input-sm mb-1 w-full" :placeholder="$t('Filter zones')" :aria-label="$t('Filter zones')" />
              <div class="border-base-300 max-h-44 space-y-1 overflow-y-auto rounded-lg border p-2">
                <label v-for="z in filteredZones" :key="z.id" class="flex items-center gap-2 text-sm">
                  <input v-model="zoneIds" type="checkbox" class="checkbox checkbox-sm" :value="z.id" /> <span class="font-mono">{{ z.name }}</span>
                </label>
                <p v-if="matchingZones.length > ZONE_LIMIT" class="text-base-content/50 text-xs">
                  {{ $t(':count more zones: refine the filter.', { count: String(matchingZones.length - ZONE_LIMIT) }) }}
                </p>
              </div>
            </div>
          </div>
          <p v-if="form.errors.scopes" class="text-error mt-1 text-xs" role="alert">{{ form.errors.scopes }}</p>
        </fieldset>

        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
