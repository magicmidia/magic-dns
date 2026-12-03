<script setup lang="ts">
import { Head, Link, router, useForm } from '@inertiajs/vue3';
import { useClipboard } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { Copy, FlaskConical, Plus, Send, Trash2, TriangleAlert } from 'lucide-vue-next';
import { computed, reactive, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import SettingsTabs from '@/Components/SettingsTabs.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import { ipInNetwork } from '@/composables/cidr';

/**
 * Generic settings page (docs/16 §5.2): `GET/PUT /settings/{group}` for any group. Known groups get sections and
 * dedicated widgets (M-CFG-GERAL, M-CFG-INTEG SSO, M-CFG-NOTIF); any other group renders its fields by value type.
 */
type Value = string | number | boolean | null | string[] | number[] | Record<string, string | boolean>;
const props = defineProps<{
    group: string;
    groups: string[];
    settings: Record<string, Value>;
    sp?: { entity_id: string; acs_url: string; metadata_url: string };
    clientIp?: string;
    /** SSO group → role map targets (Modules\Core\Enums\Role). */
    roles?: string[];
    /** General group: the active database (docs/16 §8.2). */
    database?: { driver: string; version: string | null; unavailable_features: string[] };
}>();

interface Layout {
    tab: string;
    sections: { title: string; keys: string[] }[];
    /** Fields edited on another screen: still sent unchanged (the PUT validates the whole group). */
    elsewhere?: { keys: string[]; href: string; label: string };
}
const LAYOUTS: Record<string, Layout> = {
    general: {
        tab: '/settings/general',
        sections: [
            { title: 'Instance', keys: ['organization_name', 'public_url', 'environment', 'timezone', 'locale', 'default_theme', 'force_https', 'telemetry_enabled', 'check_updates'] },
            { title: 'Records', keys: ['default_ttl'] },
        ],
    },
    security: {
        tab: '/settings/general',
        sections: [
            { title: 'settings.group.security', keys: ['session_lifetime_minutes', 'login_max_attempts', 'lockout_minutes', 'allowed_networks', 'require_two_factor', 'maintenance_mode'] },
            { title: 'Password policy', keys: ['password_min_length', 'password_history', 'password_expiry_days', 'password_uncompromised'] },
        ],
        elsewhere: { keys: ['dynamic_update_enabled', 'tsig_rotation_days'], href: '/settings/dns-security', label: 'TSIG rotation and dynamic update are on the Security tab.' },
    },
    sso: { tab: '/settings/sso', sections: [{ title: 'SAML 2.0 single sign-on', keys: ['enabled', 'idp_metadata_url', 'groups_attribute', 'group_roles', 'sso_required'] }] },
    acme: { tab: '/settings/sso', sections: [] },
    notifications: {
        tab: '/settings/notifications',
        sections: [
            { title: 'Events', keys: ['events', 'expiry_lead_days'] },
            { title: 'Channels', keys: ['alert_email'] },
            { title: 'Repeats', keys: ['mute_minutes'] },
        ],
        elsewhere: { keys: [], href: '/integrations/webhooks', label: 'Notification webhooks are in Integrations & APIs › Webhooks.' },
    },
};
// Groups that share a Settings tab show a sub-navigation.
const SUBNAV: Record<string, string[]> = { '/settings/general': ['general', 'security'], '/settings/sso': ['sso', 'acme'] };

const SELECTS: Record<string, string[]> = {
    environment: ['production', 'staging', 'development'],
    locale: ['pt_BR', 'en'],
    default_theme: ['light', 'dark', 'system'],
};
const timezones = typeof Intl.supportedValuesOf === 'function' ? Intl.supportedValuesOf('timeZone') : [];

const layout = computed<Layout>(() => {
    const known = LAYOUTS[props.group];
    const listed = new Set([...(known?.sections.flatMap((s) => s.keys) ?? []), ...(known?.elsewhere?.keys ?? [])]);
    const rest = Object.keys(props.settings).filter((key) => !listed.has(key));
    return {
        tab: known?.tab ?? '',
        elsewhere: known?.elsewhere,
        // Keys the server leaves out (check_updates without MAGICDNS_UPDATE_URL) are not shown.
        sections: [...(known?.sections ?? []).map((s) => ({ ...s, keys: s.keys.filter((key) => key in props.settings) })), ...(rest.length ? [{ title: known?.sections.length ? 'Other' : groupLabel(props.group), keys: rest }] : [])],
    };
});
const subnav = computed(() => (SUBNAV[layout.value.tab] ?? []).filter((g) => props.groups.includes(g)));

const humanize = (key: string) => key.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase());
const translated = (key: string, fallback: string) => {
    const text = trans(key);
    return text === key ? fallback : text;
};
const label = (key: string) => translated(`setting.${key}`, humanize(key));
const help = (key: string) => translated(`setting.${key}.help`, '');
const groupLabel = (group: string) => translated(`settings.group.${group}`, humanize(group));
const suffix = (key: string) => (key.endsWith('_minutes') ? 'min' : key.endsWith('_days') ? trans('days') : key.endsWith('ttl') ? 's' : '');

type Kind = 'switch' | 'number' | 'select' | 'timezone' | 'list' | 'numbers' | 'map' | 'events' | 'text';
const kind = (key: string): Kind => {
    const value = props.settings[key];
    if (key === 'events') return 'events';
    if (key in SELECTS) return 'select';
    if (key === 'timezone') return 'timezone';
    if (typeof value === 'boolean') return 'switch';
    if (typeof value === 'number') return 'number';
    if (Array.isArray(value)) return value.every((v) => typeof v === 'number') && value.length ? 'numbers' : key.endsWith('_days') ? 'numbers' : 'list';
    if (value !== null && typeof value === 'object') return 'map';
    return 'text';
};
const inputType = (key: string) => (key.endsWith('_url') ? 'url' : key.includes('email') ? 'email' : 'text');

// Lists and maps are edited as text/rows and turned back into arrays/objects on save.
const lists = reactive<Record<string, string>>({});
const maps = reactive<Record<string, { key: string; value: string }[]>>({});
for (const [key, value] of Object.entries(props.settings)) {
    if (Array.isArray(value)) lists[key] = value.join(kind(key) === 'numbers' ? ', ' : '\n');
    else if (kind(key) === 'map') maps[key] = Object.entries(value as Record<string, unknown>).map(([k, v]) => ({ key: k, value: String(v ?? '') }));
}

const form = useForm<Record<string, Value>>({ ...props.settings });
const save = () =>
    form
        .transform((data) => ({
            ...data,
            ...Object.fromEntries(
                Object.entries(lists).map(([key, text]) => [
                    key,
                    kind(key) === 'numbers'
                        ? text.split(/[\s,;]+/).filter(Boolean).map(Number)
                        : text.split('\n').map((line) => line.trim()).filter(Boolean),
                ]),
            ),
            ...Object.fromEntries(Object.entries(maps).map(([key, rows]) => [key, Object.fromEntries(rows.filter((r) => r.key.trim()).map((r) => [r.key.trim(), r.value]))])),
        }))
        .put(`/settings/${props.group}`, { preserveScroll: true });
// The notification switches (`events` group field), edited in place.
const events = computed(() => (form.events ?? {}) as Record<string, boolean>);
const errorFor = (key: string) => form.errors[key] ?? Object.entries(form.errors).find(([k]) => k.startsWith(`${key}.`))?.[1];

// Panel access allowlist: warn when saving would lock the current client out.
const lockout = computed(() => {
    if (!props.clientIp || lists.allowed_networks === undefined) return false;
    const entries = lists.allowed_networks.split('\n').map((l) => l.trim()).filter(Boolean);
    return entries.length > 0 && !entries.some((entry) => ipInNetwork(props.clientIp as string, entry));
});

const { copy, copied } = useClipboard();
const copiedValue = ref<string | null>(null);
const copyValue = (value: string) => {
    copy(value);
    copiedValue.value = value;
};

const ssoTest = ref<{ ok: boolean; entity_id: string | null; sso_url: string | null; certificates: number; error: string | null } | null>(null);
const ssoTesting = ref(false);
const testSso = async () => {
    ssoTesting.value = true;
    try {
        ssoTest.value = (await window.axios.post('/settings/sso/test', { idp_metadata_url: form.idp_metadata_url || null })).data;
    } catch (error) {
        const message = (error as { response?: { data?: { message?: string } } }).response?.data?.message;
        ssoTest.value = { ok: false, entity_id: null, sso_url: null, certificates: 0, error: message ?? trans('The test could not run.') };
    } finally {
        ssoTesting.value = false;
    }
};
const testNotifications = () => router.post('/settings/notifications/test', {}, { preserveScroll: true });
</script>

<template>
  <Head :title="$t('Settings')" />
  <AppLayout :title="$t('Settings')">
    <SettingsTabs :current="layout.tab || undefined" />

    <nav v-if="subnav.length > 1" class="mb-4 flex flex-wrap gap-1" :aria-label="$t('Sections')">
      <Link
        v-for="g in subnav"
        :key="g"
        :href="`/settings/${g}`"
        class="btn btn-sm"
        :class="g === group ? 'btn-soft btn-primary' : 'btn-text'"
        :aria-current="g === group ? 'page' : undefined"
      >
        {{ groupLabel(g) }}
      </Link>
    </nav>

    <form class="grid max-w-3xl gap-4" @submit.prevent="save">
      <section v-for="section in layout.sections" :key="section.title" class="card border-base-300 border">
        <div class="card-body gap-4">
          <h2 class="card-title text-base">{{ translated(section.title, section.title) }}</h2>

          <template v-for="key in section.keys" :key="key">
            <!-- Switch -->
            <label v-if="kind(key) === 'switch'" class="flex items-start gap-3">
              <input v-model="form[key]" type="checkbox" class="switch switch-primary mt-0.5" :aria-describedby="help(key) ? `${key}-help` : undefined" />
              <span class="min-w-0">
                <span class="block text-sm">{{ label(key) }}</span>
                <span v-if="help(key)" :id="`${key}-help`" class="text-base-content/60 block text-xs">{{ help(key) }}</span>
                <span v-if="errorFor(key)" class="text-error block text-xs" role="alert">{{ errorFor(key) }}</span>
              </span>
            </label>

            <!-- Notification events: one switch per event -->
            <fieldset v-else-if="kind(key) === 'events'">
              <legend class="mb-2 text-sm">{{ label(key) }}</legend>
              <div class="grid gap-2 sm:grid-cols-2">
                <label v-for="(_, event) in events" :key="event" class="flex items-center gap-2 text-sm">
                  <input v-model="events[event]" type="checkbox" class="switch switch-primary switch-sm" />
                  {{ $t(`notification.event.${event}`) }}
                </label>
              </div>
              <p v-if="errorFor(key)" class="text-error mt-1 text-xs" role="alert">{{ errorFor(key) }}</p>
            </fieldset>

            <!-- Key → value rows (group → role for SSO) -->
            <fieldset v-else-if="kind(key) === 'map'">
              <legend class="mb-1 text-sm">{{ label(key) }}</legend>
              <p v-if="help(key)" class="text-base-content/60 mb-2 text-xs">{{ help(key) }}</p>
              <div class="space-y-2">
                <div v-for="(row, i) in maps[key]" :key="i" class="flex gap-2">
                  <input v-model="row.key" class="input input-sm min-w-0 flex-1 font-mono" :aria-label="key === 'group_roles' ? $t('IdP group') : $t('Key')" />
                  <select v-if="key === 'group_roles'" v-model="row.value" class="select select-sm w-44" :aria-label="$t('Role')">
                    <option v-for="r in roles ?? []" :key="r" :value="r">{{ $t(`role.${r}`) }}</option>
                  </select>
                  <input v-else v-model="row.value" class="input input-sm min-w-0 flex-1" :aria-label="$t('Value')" />
                  <button type="button" class="btn btn-text btn-sm btn-square text-error" :aria-label="$t('Remove')" @click="maps[key].splice(i, 1)">
                    <Trash2 class="size-4" :stroke-width="1.5" />
                  </button>
                </div>
                <p v-if="!maps[key].length" class="text-base-content/60 text-xs">{{ $t('No entries.') }}</p>
                <button type="button" class="btn btn-soft btn-xs" @click="maps[key].push({ key: '', value: key === 'group_roles' ? 'viewer' : '' })">
                  <Plus class="size-3.5" :stroke-width="1.5" /> {{ $t('Add') }}
                </button>
              </div>
              <p v-if="errorFor(key)" class="text-error mt-1 text-xs" role="alert">{{ errorFor(key) }}</p>
            </fieldset>

            <FormField v-else :id="`s-${key}`" :label="label(key)" :error="errorFor(key)">
              <select v-if="kind(key) === 'select'" :id="`s-${key}`" v-model="form[key]" class="select w-full max-w-xs">
                <option v-for="option in SELECTS[key]" :key="option" :value="option">{{ $t(`setting.${key}.${option}`) }}</option>
              </select>
              <template v-else-if="kind(key) === 'timezone'">
                <input :id="`s-${key}`" v-model="form[key]" class="input w-full max-w-xs" list="timezones" autocomplete="off" />
                <datalist id="timezones"><option v-for="tz in timezones" :key="tz" :value="tz" /></datalist>
              </template>
              <div v-else-if="kind(key) === 'number'" class="flex items-center gap-2">
                <input :id="`s-${key}`" v-model.number="form[key]" type="number" class="input w-40 font-mono" />
                <span v-if="suffix(key)" class="text-base-content/60 text-sm">{{ suffix(key) }}</span>
              </div>
              <input v-else-if="kind(key) === 'numbers'" :id="`s-${key}`" v-model="lists[key]" class="input w-full max-w-xs font-mono" :placeholder="'30, 14, 7'" />
              <textarea
                v-else-if="kind(key) === 'list'"
                :id="`s-${key}`"
                v-model="lists[key]"
                class="textarea w-full font-mono text-sm"
                rows="4"
                :placeholder="key === 'allowed_networks' ? '10.0.0.0/8\n2001:db8::/32' : undefined"
              />
              <input v-else :id="`s-${key}`" v-model="form[key]" :type="inputType(key)" class="input w-full" />
              <p v-if="help(key)" class="text-base-content/60 mt-1 text-xs">{{ help(key) }}</p>
              <template v-if="key === 'allowed_networks' && clientIp">
                <p class="text-base-content/60 mt-1 text-xs">{{ $t('Your current IP: :ip', { ip: clientIp }) }}</p>
                <p v-if="lockout" class="alert alert-soft alert-warning mt-2 text-sm" role="alert">
                  <TriangleAlert class="size-4 shrink-0" :stroke-width="1.5" />
                  {{ $t('Your IP :ip is not in this list: saving locks you out of the panel.', { ip: clientIp }) }}
                </p>
              </template>
            </FormField>
          </template>

          <!-- SSO: test the IdP metadata -->
          <div v-if="group === 'sso' && section.keys.includes('idp_metadata_url')" class="space-y-2">
            <button type="button" class="btn btn-soft btn-sm" :disabled="ssoTesting || !form.idp_metadata_url" @click="testSso">
              <span v-if="ssoTesting" class="loading loading-spinner loading-xs" aria-hidden="true" />
              <FlaskConical v-else class="size-4" :stroke-width="1.5" /> {{ $t('Test IdP metadata') }}
            </button>
            <div v-if="ssoTest" class="alert alert-soft text-sm" :class="ssoTest.ok ? 'alert-success' : 'alert-error'" role="status">
              <div v-if="ssoTest.ok" class="grid gap-0.5">
                <span>{{ $t('Metadata read.') }}</span>
                <span class="font-mono text-xs">{{ ssoTest.entity_id }}</span>
                <span class="font-mono text-xs">{{ ssoTest.sso_url }}</span>
                <span class="text-xs">{{ $t(':count signing certificate(s)', { count: String(ssoTest.certificates) }) }}</span>
              </div>
              <span v-else>{{ ssoTest.error }}</span>
            </div>
          </div>
        </div>
      </section>

      <!-- General: active database and the features it turns off (decision 8-7) -->
      <section v-if="database" class="card border-base-300 border">
        <div class="card-body gap-3">
          <h2 class="card-title text-base">{{ $t('Database') }}</h2>
          <p class="text-sm">
            {{ $t(`setup.driver.${database.driver}`) }}
            <span v-if="database.version" class="text-base-content/60 font-mono text-xs">{{ database.version }}</span>
          </p>
          <div v-if="database.unavailable_features.length" class="alert alert-soft alert-warning text-sm" role="alert">
            <TriangleAlert class="size-4 shrink-0" :stroke-width="1.5" />
            <div>
              <p>{{ $t('These features need PostgreSQL and stay disabled:') }}</p>
              <ul class="mt-1 list-disc ps-5">
                <li v-for="f in database.unavailable_features" :key="f">{{ $t(`setup.pg.${f}`) }}</li>
              </ul>
            </div>
          </div>
        </div>
      </section>

      <!-- SSO: service provider URLs for the IdP -->
      <section v-if="sp" class="card border-base-300 border">
        <div class="card-body gap-3">
          <h2 class="card-title text-base">{{ $t('Service provider (this panel)') }}</h2>
          <p class="text-base-content/60 text-sm">{{ $t('Register these values in the identity provider.') }}</p>
          <div v-for="(value, name) in sp" :key="name" class="flex items-center gap-2">
            <span class="text-base-content/60 w-36 shrink-0 text-sm">{{ $t(`sso.sp.${name}`) }}</span>
            <code class="bg-base-200 min-w-0 flex-1 truncate rounded-lg px-2 py-1 font-mono text-xs" :title="value">{{ value }}</code>
            <button type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Copy')" @click="copyValue(value)">
              <Copy class="size-4" :stroke-width="1.5" />
            </button>
          </div>
          <p v-if="copied && copiedValue" class="text-success text-xs" role="status">{{ $t('Copied.') }}</p>
        </div>
      </section>

      <p v-if="layout.elsewhere" class="text-base-content/60 text-sm">
        {{ $t(layout.elsewhere.label) }}
        <Link :href="layout.elsewhere.href" class="link link-primary">{{ $t('Open') }}</Link>
      </p>

      <div class="flex flex-wrap gap-2">
        <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing || !layout.sections.length">{{ $t('Save') }}</button>
        <button v-if="group === 'notifications'" type="button" class="btn btn-soft btn-sm" @click="testNotifications">
          <Send class="size-4" :stroke-width="1.5" /> {{ $t('Send test notification') }}
        </button>
      </div>
    </form>
  </AppLayout>
</template>
