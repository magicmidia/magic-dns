<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { computed, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import ZonePicker, { type ZoneRef } from '@/Components/ZonePicker.vue';

/** User being edited (UserShow `user` prop + direct zones); absent = new user. */
export interface EditableUser {
    id: string;
    name: string;
    email: string;
    phone: string | null;
    job_title: string | null;
    role: string | null;
    auth_method: string;
    access_expires_at: string | null;
    require_two_factor: boolean;
    allow_api_tokens: boolean;
    restrict_to_networks: boolean;
    restrict_zones: boolean;
    emergency_access: boolean;
}

/**
 * User form in 4 steps (docs/16 C27, M-USER: Data, Role, Zones, Access). Every field is sent on save: the backend
 * fills omitted flags with their defaults.
 */
const props = defineProps<{ roles: string[]; authMethods: string[] }>();

const STEPS = [
    { label: 'Data', fields: ['name', 'email', 'phone', 'job_title'] },
    { label: 'Role', fields: ['role'] },
    { label: 'Zones', fields: ['restrict_zones', 'zone_ids'] },
    { label: 'Access', fields: ['auth_method', 'invite', 'password', 'access_expires_at', 'require_two_factor', 'allow_api_tokens', 'restrict_to_networks', 'emergency_access'] },
];

const dialog = ref<HTMLDialogElement | null>(null);
const step = ref(0);
const editingId = ref<string | null>(null);
const zones = ref<ZoneRef[]>([]);
const blank = () => ({
    name: '',
    email: '',
    phone: '',
    job_title: '',
    role: 'viewer' as string | null,
    auth_method: 'password',
    invite: true,
    password: '',
    access_expires_at: '',
    require_two_factor: false,
    allow_api_tokens: true,
    restrict_to_networks: false,
    restrict_zones: false,
    emergency_access: false,
});
const form = useForm(blank());

const open = (user?: EditableUser, directZones: ZoneRef[] = []) => {
    editingId.value = user?.id ?? null;
    step.value = 0;
    form.clearErrors();
    Object.assign(
        form,
        user
            ? {
                  ...blank(),
                  ...user,
                  phone: user.phone ?? '',
                  job_title: user.job_title ?? '',
                  invite: false,
                  access_expires_at: user.access_expires_at ? user.access_expires_at.slice(0, 10) : '',
              }
            : blank(),
    );
    zones.value = [...directZones];
    dialog.value?.showModal();
};
defineExpose({ open });

const usesPassword = computed(() => form.auth_method === 'password');
const save = () => {
    const options = {
        preserveScroll: true,
        onSuccess: () => dialog.value?.close(),
        // Jump to the first step with an error.
        onError: (errors: Record<string, string>) => {
            const index = STEPS.findIndex((s) => Object.keys(errors).some((key) => s.fields.includes(key.split('.')[0])));
            if (index >= 0) step.value = index;
        },
    };
    form.transform((data) => ({
        ...data,
        invite: !editingId.value && usesPassword.value && data.invite,
        password: data.password || null,
        phone: data.phone || null,
        job_title: data.job_title || null,
        // End of the chosen day, local time.
        access_expires_at: data.access_expires_at ? new Date(`${data.access_expires_at}T23:59:59`).toISOString() : null,
        zone_ids: data.restrict_zones ? zones.value.map((z) => z.id) : [],
    }));
    if (editingId.value) form.put(`/users/${editingId.value}`, options);
    else form.post('/users', options);
};
const stepHasError = (index: number) => Object.keys(form.errors).some((key) => STEPS[index].fields.includes(key.split('.')[0]));
const today = new Date().toISOString().slice(0, 10);
</script>

<template>
  <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-2xl rounded-[13px] p-0 backdrop:bg-black/40" aria-labelledby="user-form-title">
    <form class="flex flex-col sm:flex-row" @submit.prevent="save">
      <nav class="bg-base-200/60 border-base-300 shrink-0 border-b p-4 sm:w-44 sm:border-b-0 sm:border-r" :aria-label="$t('Steps')">
        <h2 id="user-form-title" class="mb-3 text-base font-semibold">{{ editingId ? $t('Edit user') : $t('New user') }}</h2>
        <ol class="flex gap-1 sm:flex-col">
          <li v-for="(s, i) in STEPS" :key="s.label">
            <button
              type="button"
              class="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-sm"
              :class="i === step ? 'bg-primary/10 text-primary font-medium' : 'hover:bg-base-300/50'"
              :aria-current="i === step ? 'step' : undefined"
              @click="step = i"
            >
              <span class="border-current flex size-5 shrink-0 items-center justify-center rounded-full border font-mono text-[11px]">{{ i + 1 }}</span>
              <span class="max-sm:sr-only">{{ $t(s.label) }}</span>
              <span v-if="stepHasError(i)" class="bg-error ml-auto size-1.5 rounded-full" :aria-label="$t('Has errors')" />
            </button>
          </li>
        </ol>
      </nav>

      <div class="flex min-h-80 min-w-0 flex-1 flex-col gap-3 p-5">
        <template v-if="step === 0">
          <FormField id="u-name" :label="$t('Name')" :error="form.errors.name">
            <input id="u-name" v-model="form.name" class="input w-full" maxlength="255" required />
          </FormField>
          <FormField id="u-email" :label="$t('E-mail')" :error="form.errors.email">
            <input id="u-email" v-model="form.email" type="email" class="input w-full" maxlength="255" required />
          </FormField>
          <div class="grid gap-3 sm:grid-cols-2">
            <FormField id="u-phone" :label="$t('Phone')" :error="form.errors.phone">
              <input id="u-phone" v-model="form.phone" type="tel" class="input w-full" maxlength="40" />
            </FormField>
            <FormField id="u-job" :label="$t('Job title')" :error="form.errors.job_title">
              <input id="u-job" v-model="form.job_title" class="input w-full" maxlength="100" />
            </FormField>
          </div>
        </template>

        <fieldset v-else-if="step === 1" class="space-y-2">
          <legend class="mb-1 text-sm">{{ $t('Role') }}</legend>
          <label v-for="r in [null, ...props.roles]" :key="r ?? 'none'" class="border-base-300 has-[:checked]:border-primary flex items-start gap-3 rounded-lg border p-3">
            <input v-model="form.role" type="radio" name="u-role" class="radio radio-sm radio-primary mt-0.5" :value="r" />
            <span>
              <span class="block text-sm font-medium">{{ r ? $t(`role.${r}`) : $t('No global role (teams only)') }}</span>
              <span class="text-base-content/60 block text-xs">{{ $t(`role.${r ?? 'none'}.description`) }}</span>
            </span>
          </label>
          <p v-if="form.errors.role" class="text-error text-xs" role="alert">{{ form.errors.role }}</p>
        </fieldset>

        <template v-else-if="step === 2">
          <label class="flex items-start gap-3">
            <input v-model="form.restrict_zones" type="checkbox" class="switch switch-primary mt-0.5" />
            <span>
              <span class="block text-sm">{{ $t('Only selected zones') }}</span>
              <span class="text-base-content/60 block text-xs">{{ $t('Off: every zone the role allows. Team scopes still apply.') }}</span>
            </span>
          </label>
          <ZonePicker
            v-if="form.restrict_zones"
            :label="$t('Zones')"
            :selected="zones"
            @pick="(z) => zones.push(z)"
            @remove="(z) => (zones = zones.filter((x) => x.id !== z.id))"
          />
          <p v-if="(form.errors as Record<string, string>).zone_ids" class="text-error text-xs" role="alert">{{ (form.errors as Record<string, string>).zone_ids }}</p>
        </template>

        <template v-else>
          <FormField id="u-auth" :label="$t('Authentication method')" :error="form.errors.auth_method">
            <select id="u-auth" v-model="form.auth_method" class="select w-full">
              <option v-for="m in authMethods" :key="m" :value="m">{{ $t(`auth_method.${m}`) }}</option>
            </select>
          </FormField>
          <label v-if="!editingId && usesPassword" class="flex items-start gap-3">
            <input v-model="form.invite" type="checkbox" class="switch switch-primary mt-0.5" />
            <span>
              <span class="block text-sm">{{ $t('Send invitation') }}</span>
              <span class="text-base-content/60 block text-xs">{{ $t('The user chooses the password through a link valid for 72 hours.') }}</span>
            </span>
          </label>
          <FormField
            v-if="usesPassword && (editingId || !form.invite)"
            id="u-password"
            :label="editingId ? $t('New password (optional)') : $t('Password')"
            :error="form.errors.password"
          >
            <input id="u-password" v-model="form.password" type="password" class="input w-full" autocomplete="new-password" :required="!editingId" />
          </FormField>
          <FormField id="u-expires" :label="$t('Access expires on (optional)')" :error="form.errors.access_expires_at">
            <input id="u-expires" v-model="form.access_expires_at" type="date" class="input w-48" :min="today" />
          </FormField>
          <div class="grid gap-2 sm:grid-cols-2">
            <label v-for="flag in ['require_two_factor', 'allow_api_tokens', 'restrict_to_networks', 'emergency_access'] as const" :key="flag" class="flex items-center gap-2 text-sm">
              <input v-model="form[flag]" type="checkbox" class="checkbox checkbox-sm" />
              {{ $t(`user.flag.${flag}`) }}
            </label>
          </div>
        </template>

        <div class="mt-auto flex items-center gap-2 pt-3">
          <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
          <span class="flex-1" />
          <button v-if="step > 0" type="button" class="btn btn-soft btn-sm" @click="step--">{{ $t('Back') }}</button>
          <button v-if="step < STEPS.length - 1" type="button" class="btn btn-soft btn-sm" @click="step++">{{ $t('Next') }}</button>
          <!-- Editing saves from any step; a new user saves from the last one. -->
          <button v-if="editingId || step === STEPS.length - 1" type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">
            {{ !editingId && usesPassword && form.invite ? $t('Send invitation') : $t('Save') }}
          </button>
        </div>
      </div>
    </form>
  </dialog>
</template>
