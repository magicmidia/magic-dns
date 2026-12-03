<script setup lang="ts">
import { Head, router } from '@inertiajs/vue3';
import { loadLanguageAsync, trans } from 'laravel-vue-i18n';
import { Check, CircleAlert, CircleCheck, CircleX, Copy, Database, Download, FlaskConical, Loader, RefreshCw, Send, TriangleAlert } from 'lucide-vue-next';
import { computed, reactive, ref } from 'vue';
import AppLogo from '@/Components/AppLogo.vue';
import FormField from '@/Components/FormField.vue';
import '@/composables/useTheme';
import CredentialFields from '../../../../Nodes/resources/js/Components/CredentialFields.vue';
import { type CredentialField, syncModes } from '../../../../Nodes/resources/js/driverTypes';
import { furthestReachable, type SetupStep, stepOfError, stepReady, stepsFor } from '../setupWizard';

interface Requirement { key: string; status: 'ok' | 'warn' | 'err'; detail: string; fix: string | null }
interface Probe { ok: boolean; version: string | null; version_ok: boolean; current: boolean; pending_migrations: number | null; unavailable_features: string[]; error: string | null }
interface Task { key: string; status: 'done' | 'failed' | 'manual'; lines?: string[]; imported?: number; error?: string | null; install_command?: string; zones?: number; records?: number }
interface DriverTest { ok: boolean; version: string | null; message: string; latency_ms: number | null; zones: { name: string; records: number; exists: boolean }[] | null }

const props = defineProps<{
    requirements: Requirement[];
    blocked: boolean;
    database: {
        current: { driver: string; host: string | null; port: number | string | null; database: string | null; username: string | null; pending_migrations: number | null };
        drivers: { value: string; default: boolean; min_version: string }[];
        pgsql_only: string[];
    };
    telemetry: { available: boolean; payload: Record<string, unknown> };
    defaults: {
        organization_name: string;
        public_url: string;
        timezone: string;
        locale: string;
        default_theme: string;
        default_ttl: number;
        check_updates: boolean;
        check_updates_available: boolean;
        ns: string[];
        soa_contact: string;
    };
    dnsDrivers: { key: string; fields: CredentialField[] }[];
    timezones: string[];
    passwordPolicy: { min_length: number; uncompromised: boolean };
    modes: string[];
}>();

const step = ref(0);
const mode = ref(props.modes[0] ?? 'new');
const instance = reactive({
    organization_name: props.defaults.organization_name,
    public_url: props.defaults.public_url,
    environment: 'production',
    timezone: props.defaults.timezone,
    locale: props.defaults.locale,
    default_theme: props.defaults.default_theme,
    force_https: props.defaults.public_url.startsWith('https://'),
    telemetry_enabled: false,
    check_updates: props.defaults.check_updates,
});
const admin = reactive({ name: '', email: '', password: '', password_confirmation: '', require_two_factor: true, emergency_access: false });
const server = reactive({
    kind: 'later',
    default_ttl: props.defaults.default_ttl as number | null,
    ns: props.defaults.ns.join('\n'),
    soa_contact: props.defaults.soa_contact,
    import: true,
});
const nsList = () => server.ns.split(/[\s,]+/).filter(Boolean);

// Administrator 2FA: enrolled here (TOTP), confirmed with a code before the installation saves it.
const twoFactor = ref<{ svg: string; secret: string; recovery_codes: string[] } | null>(null);
const twoFactorCode = ref('');
const twoFactorConfirmed = ref(false);
const twoFactorBusy = ref(false);
const twoFactorError = ref<string | undefined>();
const startTwoFactor = async () => {
    twoFactorBusy.value = true;
    twoFactorError.value = undefined;
    try {
        twoFactor.value = (await window.axios.post('/setup/two-factor', { email: admin.email })).data;
        twoFactorConfirmed.value = false;
        twoFactorCode.value = '';
    } catch (error) {
        twoFactorError.value = Object.values(firstErrors((error as { response?: { data?: { errors?: Record<string, string[]> } } }).response?.data?.errors))[0] ?? trans('The test could not run.');
    } finally {
        twoFactorBusy.value = false;
    }
};
const confirmTwoFactor = async () => {
    twoFactorBusy.value = true;
    twoFactorError.value = undefined;
    try {
        await window.axios.post('/setup/two-factor/confirm', { code: twoFactorCode.value });
        twoFactorConfirmed.value = true;
    } catch (error) {
        twoFactorError.value = firstErrors((error as { response?: { data?: { errors?: Record<string, string[]> } } }).response?.data?.errors).code ?? trans('The test could not run.');
    } finally {
        twoFactorBusy.value = false;
    }
};
const recoveryText = computed(() => twoFactor.value?.recovery_codes.join('\n') ?? '');
const copyRecovery = () => navigator.clipboard?.writeText(recoveryText.value);
const recoveryHref = computed(() => `data:text/plain;charset=utf-8,${encodeURIComponent(recoveryText.value + '\n')}`);

// External driver: the Drivers screen's form, tested before the installation adds it.
const driver = reactive({ name: '', driver_type: props.dnsDrivers[0]?.key ?? '', sync_mode: 'managed' as string, credentials: {} as Record<string, string | number | boolean> });
const driverFields = computed(() => props.dnsDrivers.find((d) => d.key === driver.driver_type)?.fields ?? []);
const driverTest = ref<DriverTest | null>(null);
const driverBusy = ref(false);
const driverErrors = ref<Record<string, string>>({});
const driverPayload = () => {
    const { endpoint, ...credentials } = driver.credentials;
    return { name: driver.name, driver_type: driver.driver_type, sync_mode: driver.sync_mode, endpoint: endpoint || null, credentials };
};
const selectDnsDriver = () => {
    driver.credentials = Object.fromEntries(driverFields.value.map((f) => [f.name, f.default ?? (f.type === 'checkbox' ? false : '')]));
    driverTest.value = null;
};
selectDnsDriver();
const testDriver = async () => {
    driverBusy.value = true;
    driverErrors.value = {};
    try {
        driverTest.value = (await window.axios.post('/setup/driver/test', driverPayload())).data;
    } catch (error) {
        driverErrors.value = firstErrors((error as { response?: { data?: { errors?: Record<string, string[]> } } }).response?.data?.errors);
        driverTest.value = null;
    } finally {
        driverBusy.value = false;
    }
};
const driverError = (name: string) => driverErrors.value[name === 'endpoint' ? 'endpoint' : `credentials.${name}`];

// Database: starts on the running connection (the installation always runs on it).
const db = reactive({
    driver: props.database.current.driver,
    host: props.database.current.host ?? '',
    port: props.database.current.port ? Number(props.database.current.port) : null,
    database: props.database.current.database ?? '',
    username: props.database.current.username ?? '',
    password: '',
    sslmode: 'prefer',
});
const probe = ref<Probe | null>(null);
const saved = ref<{ env_written: boolean; env_lines: string[]; migrated: boolean; restart_required: boolean } | null>(null);
const dbBusy = ref<'test' | 'save' | null>(null);
const dbErrors = ref<Record<string, string>>({});
const defaultPort: Record<string, number> = { pgsql: 5432, mysql: 3306 };
const selectDriver = (driver: string) => {
    db.driver = driver;
    db.port = defaultPort[driver] ?? null;
    probe.value = null;
    saved.value = null;
};
const firstErrors = (errors: Record<string, string[]> | undefined) => Object.fromEntries(Object.entries(errors ?? {}).map(([k, v]) => [k, v[0]]));
const callDatabase = async (action: 'test' | 'save') => {
    dbBusy.value = action;
    dbErrors.value = {};
    try {
        const payload = db.driver === 'sqlite' ? { driver: db.driver, database: db.database } : { ...db, password: db.password || null };
        const { data } = await window.axios.post(action === 'test' ? '/setup/database/test' : '/setup/database', payload);
        probe.value = data;
        if (action === 'save') saved.value = data;
    } catch (error) {
        dbErrors.value = firstErrors((error as { response?: { data?: { errors?: Record<string, string[]> } } }).response?.data?.errors);
        probe.value = null;
    } finally {
        dbBusy.value = null;
    }
};

// E-mail (optional): tested with a real message before the installation.
const mailEnabled = ref(false);
const mail = reactive({ mailer: 'smtp', host: '', port: 587 as number | null, username: '', password: '', scheme: 'smtp', from_address: '', from_name: 'MagicDNS' });
const mailTo = ref('');
const mailTest = ref<{ ok: boolean; error: string | null } | null>(null);
const mailBusy = ref(false);
const testMail = async () => {
    mailBusy.value = true;
    try {
        mailTest.value = (await window.axios.post('/setup/mail/test', { ...mail, to: mailTo.value })).data;
    } catch (error) {
        const errors = firstErrors((error as { response?: { data?: { errors?: Record<string, string[]> } } }).response?.data?.errors);
        mailTest.value = { ok: false, error: Object.values(errors)[0] ?? trans('The test could not run.') };
    } finally {
        mailBusy.value = false;
    }
};

const state = computed(() => ({
    mode: mode.value,
    blocked: props.blocked,
    database: probe.value,
    instance,
    admin: { ...admin, two_factor_confirmed: twoFactorConfirmed.value },
    minPasswordLength: props.passwordPolicy.min_length,
    server: { kind: server.kind, default_ttl: server.default_ttl, driver_tested: !!driverTest.value?.ok },
    restore: { file: archive.value !== null, confirmed: restoreConfirmed.value },
}));
const steps = computed(() => stepsFor(mode.value));
const reachable = computed(() => furthestReachable(state.value));
const current = computed<SetupStep>(() => steps.value[step.value]);
const go = (index: number) => {
    if (index <= reachable.value) step.value = index;
};
const recheck = () => router.reload({ only: ['requirements', 'blocked'] });
const setLocale = (locale: string) => {
    instance.locale = locale;
    loadLanguageAsync(locale);
};

// Password meter against the policy: length only (the server also refuses leaked passwords when configured).
const strength = computed(() => {
    const p = admin.password;
    if (!p) return 0;
    const variety = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(p)).length;
    return p.length < props.passwordPolicy.min_length ? 1 : Math.min(4, 1 + Math.floor(p.length / props.passwordPolicy.min_length) + (variety >= 3 ? 1 : 0));
});

// Review → run.
const running = ref(false);
const runErrors = ref<Record<string, string>>({});
const result = ref<{ tasks: Task[]; next: string } | null>(null);
const install = async () => {
    running.value = true;
    runErrors.value = {};
    try {
        const { data } = await window.axios.post('/setup', {
            mode: mode.value,
            instance,
            mail: mailEnabled.value ? { ...mail, username: mail.username || null, password: mail.password || null } : null,
            admin,
            server: server.kind === 'driver' ? { kind: server.kind, driver: driverPayload(), import: server.import } : { kind: server.kind },
            dns: { default_ttl: server.default_ttl, ns: nsList(), soa_contact: server.soa_contact || null },
        });
        result.value = data;
    } catch (error) {
        runErrors.value = firstErrors((error as { response?: { data?: { errors?: Record<string, string[]> } } }).response?.data?.errors);
        const first = Object.keys(runErrors.value)[0];
        if (first) step.value = steps.value.indexOf(stepOfError(first));
        else runErrors.value = { general: trans('The installation failed. Check the server log and try again.') };
    } finally {
        running.value = false;
    }
};
const err = (key: string) => runErrors.value[key];

// "Restaurar backup": the uploaded archive replaces the database chosen in the database step.
const archive = ref<File | null>(null);
const archivePassword = ref('');
const restoreConfirmed = ref(false);
const pickArchive = (event: Event) => {
    archive.value = (event.target as HTMLInputElement).files?.[0] ?? null;
};
const restore = async () => {
    if (!archive.value || !confirm(trans('Restore :file? Everything in this database is replaced by the backup.', { file: archive.value.name }))) return;
    running.value = true;
    runErrors.value = {};
    const form = new FormData();
    form.append('file', archive.value);
    if (archivePassword.value) form.append('password', archivePassword.value);
    form.append('confirm', '1');
    try {
        result.value = (await window.axios.post('/setup/restore', form)).data;
    } catch (error) {
        runErrors.value = firstErrors((error as { response?: { data?: { errors?: Record<string, string[]> } } }).response?.data?.errors);
        if (!Object.keys(runErrors.value).length) runErrors.value = { general: trans('The restore failed. Check the server log and try again.') };
    } finally {
        running.value = false;
    }
};
const copyCommand = (text: string) => navigator.clipboard?.writeText(text);
const summary = computed<[SetupStep, string][]>(() => [
    ['welcome', `${trans(`setup.mode.${mode.value}`)} · ${instance.locale} · ${instance.timezone}`],
    ['database', `${trans(`setup.driver.${db.driver}`)} · ${db.driver === 'sqlite' ? db.database : `${db.host}:${db.port}/${db.database}`}`],
    ['instance', `${instance.organization_name} · ${instance.public_url}${mailEnabled.value ? ` · ${mail.from_address}` : ''}`],
    ['admin', `${admin.name} · ${admin.email}${admin.require_two_factor ? ` · ${trans('2FA required')}` : ''}`],
    [
        'server',
        [
            trans(`setup.server.${server.kind}`) + (server.kind === 'driver' ? ` (${trans(`driver.${driver.driver_type}`)} · ${driver.name})` : ''),
            `TTL ${server.default_ttl}`,
            ...(nsList().length ? [nsList().join(', ')] : []),
            ...(server.soa_contact ? [server.soa_contact] : []),
        ].join(' · '),
    ],
]);

const reqIcon = { ok: CircleCheck, warn: CircleAlert, err: CircleX };
const reqClass = { ok: 'text-success', warn: 'text-warning', err: 'text-error' };
const taskClass = { done: 'text-success', failed: 'text-error', manual: 'text-warning' };
const reqCounts = computed(() => ({ ok: 0, warn: 0, err: 0, ...props.requirements.reduce<Record<string, number>>((acc, r) => ({ ...acc, [r.status]: (acc[r.status] ?? 0) + 1 }), {}) }));
</script>

<template>
  <Head :title="$t('Setup')" />
  <main class="bg-base-200 text-base-content min-h-screen p-3 sm:p-6">
    <div class="mx-auto max-w-5xl">
      <header class="mb-6 flex items-center gap-3">
        <AppLogo />
        <span class="text-base-content/60 text-sm">{{ $t('Setup') }}</span>
      </header>

      <!-- Installation result -->
      <section v-if="result" class="card border-base-300 border">
        <div class="card-body gap-4">
          <h1 class="text-lg font-semibold">{{ mode === 'restore' ? $t('Backup restored') : $t('MagicDNS is installed') }}</h1>
          <ul class="space-y-2">
            <li v-for="task in result.tasks" :key="task.key" class="text-sm">
              <span class="flex items-center gap-2" :class="taskClass[task.status]">
                <Check v-if="task.status === 'done'" class="size-4" :stroke-width="1.5" />
                <TriangleAlert v-else class="size-4" :stroke-width="1.5" />
                <span class="text-base-content">{{ $t(`setup.task.${task.key}`) }}</span>
                <span class="text-xs">{{ $t(`setup.task_status.${task.status}`) }}</span>
                <span v-if="task.key === 'driver' && task.status === 'done' && task.imported" class="text-base-content/60 text-xs">{{ $t(':count zones imported', { count: String(task.imported) }) }}</span>
              </span>
              <p v-if="task.key === 'restore'" class="text-base-content/60 mt-1 text-xs">{{ $t(':zones zones, :records records. Sign in with an account from the backup.', { zones: String(task.zones ?? 0), records: String(task.records ?? 0) }) }}</p>
              <template v-if="task.install_command">
                <p class="text-base-content/60 mt-1 text-xs">{{ $t('Run on the Linux server of the node (the token is valid for 15 minutes; Topology issues a new one):') }}</p>
                <div class="mt-1 flex items-start gap-2">
                  <pre class="bg-base-200 min-w-0 flex-1 overflow-x-auto rounded-lg p-2 font-mono text-xs">{{ task.install_command }}</pre>
                  <button type="button" class="btn btn-soft btn-xs" @click="copyCommand(task.install_command)"><Copy class="size-3.5" :stroke-width="1.5" /> {{ $t('Copy') }}</button>
                </div>
              </template>
              <p v-if="task.error" class="text-error mt-1 font-mono text-xs">{{ task.error }}</p>
              <template v-if="task.lines?.length">
                <p class="text-base-content/60 mt-1 text-xs">{{ $t('Set these variables in the environment and restart:') }}</p>
                <pre class="bg-base-200 mt-1 overflow-x-auto rounded-lg p-2 font-mono text-xs">{{ task.lines.join('\n') }}</pre>
              </template>
            </li>
          </ul>
          <div class="flex flex-wrap gap-2">
            <a :href="result.next" class="btn btn-primary btn-sm">{{ mode === 'restore' ? $t('Sign in') : $t('Continue') }}</a>
            <template v-if="mode !== 'restore'">
            <a href="/" class="btn btn-soft btn-sm">{{ $t('Overview') }}</a>
            <a href="/zones" class="btn btn-soft btn-sm">{{ $t('Zones & Records') }}</a>
            <a href="/drivers" class="btn btn-soft btn-sm">{{ $t('Nodes & Drivers') }}</a>
            </template>
          </div>
        </div>
      </section>

      <div v-else class="flex flex-col gap-4 md:flex-row">
        <!-- Step rail -->
        <nav class="md:w-56 md:shrink-0" :aria-label="$t('Setup steps')">
          <ol class="flex gap-1 overflow-x-auto md:flex-col">
            <li v-for="(s, i) in steps" :key="s">
              <button
                type="button"
                class="flex w-full items-center gap-2 rounded-lg px-2 py-2 text-left text-sm disabled:opacity-50"
                :class="i === step ? 'bg-base-100 border-base-300 border font-medium' : 'hover:bg-base-100/60'"
                :disabled="i > reachable"
                :aria-current="i === step ? 'step' : undefined"
                @click="go(i)"
              >
                <span
                  class="flex size-6 shrink-0 items-center justify-center rounded-full border font-mono text-xs"
                  :class="i < step && stepReady(s, state) ? 'bg-success text-success-content border-success' : i === step ? 'border-primary text-primary' : 'border-base-300'"
                >
                  <Check v-if="i < step && stepReady(s, state)" class="size-3.5" :stroke-width="2" />
                  <template v-else>{{ i + 1 }}</template>
                </span>
                <span class="max-md:sr-only">{{ $t(`setup.step.${s}`) }}</span>
              </button>
            </li>
          </ol>
        </nav>

        <section class="card border-base-300 min-w-0 flex-1 border">
          <div class="card-body gap-4">
            <h1 class="text-lg font-semibold">{{ $t(`setup.step.${current}`) }}</h1>

            <!-- 1. Welcome -->
            <template v-if="current === 'welcome'">
              <p class="text-base-content/70 text-sm">{{ $t('Welcome to MagicDNS. A few minutes and the Control Plane is ready.') }}</p>
              <fieldset class="grid gap-2 sm:grid-cols-3">
                <legend class="mb-1 text-sm">{{ $t('Installation type') }}</legend>
                <label v-for="m in modes" :key="m" class="border-base-300 has-[:checked]:border-primary has-[:checked]:bg-primary/5 rounded-lg border p-3">
                  <input v-model="mode" type="radio" name="mode" class="radio radio-sm radio-primary" :value="m" />
                  <span class="mt-1 block text-sm font-medium">{{ $t(`setup.mode.${m}`) }}</span>
                  <span class="text-base-content/60 block text-xs">{{ $t(`setup.mode.${m}.help`) }}</span>
                </label>
              </fieldset>
              <div class="grid gap-3 sm:grid-cols-2">
                <FormField id="s-locale" :label="$t('Language')" :error="err('instance.locale')">
                  <select id="s-locale" :value="instance.locale" class="select w-full" @change="setLocale(($event.target as HTMLSelectElement).value)">
                    <option value="pt_BR">{{ $t('setting.locale.pt_BR') }}</option>
                    <option value="en">{{ $t('setting.locale.en') }}</option>
                  </select>
                </FormField>
                <FormField id="s-tz" :label="$t('Time zone')" :error="err('instance.timezone')">
                  <select id="s-tz" v-model="instance.timezone" class="select w-full">
                    <option v-for="tz in timezones" :key="tz" :value="tz">{{ tz }}</option>
                  </select>
                </FormField>
              </div>
            </template>

            <!-- 2. Requirements -->
            <template v-else-if="current === 'requirements'">
              <p class="text-sm">
                <span class="text-success">{{ $t(':count passed', { count: String(reqCounts.ok) }) }}</span> ·
                <span class="text-warning">{{ $t(':count warnings', { count: String(reqCounts.warn) }) }}</span> ·
                <span class="text-error">{{ $t(':count failed', { count: String(reqCounts.err) }) }}</span>
              </p>
              <ul class="divide-base-300 border-base-300 divide-y rounded-lg border">
                <li v-for="r in requirements" :key="r.key" class="flex gap-3 p-3">
                  <component :is="reqIcon[r.status]" class="mt-0.5 size-4 shrink-0" :class="reqClass[r.status]" :stroke-width="1.5" :aria-label="$t(`setup.status.${r.status}`)" />
                  <div class="min-w-0 flex-1">
                    <p class="text-sm">{{ $t(`setup.req.${r.key}`) }} <span class="text-base-content/60 font-mono text-xs">{{ r.detail }}</span></p>
                    <p v-if="r.fix" class="text-base-content/70 font-mono text-xs">{{ r.fix }}</p>
                  </div>
                </li>
              </ul>
              <p v-if="blocked" class="alert alert-soft alert-error text-sm" role="alert">{{ $t('Fix the failed requirements first.') }}</p>
              <div><button type="button" class="btn btn-soft btn-sm" @click="recheck"><RefreshCw class="size-4" :stroke-width="1.5" /> {{ $t('Check again') }}</button></div>
            </template>

            <!-- 3. Database -->
            <template v-else-if="current === 'database'">
              <fieldset class="grid gap-2 sm:grid-cols-3">
                <legend class="mb-1 text-sm">{{ $t('Database') }}</legend>
                <label v-for="d in database.drivers" :key="d.value" class="border-base-300 has-[:checked]:border-primary has-[:checked]:bg-primary/5 rounded-lg border p-3">
                  <input type="radio" name="driver" class="radio radio-sm radio-primary" :value="d.value" :checked="db.driver === d.value" @change="selectDriver(d.value)" />
                  <span class="mt-1 flex items-center gap-1 text-sm font-medium"><Database class="size-4" :stroke-width="1.5" /> {{ $t(`setup.driver.${d.value}`) }}</span>
                  <span class="text-base-content/60 block text-xs">{{ $t('Version :version or later', { version: d.min_version }) }}<template v-if="d.default"> · {{ $t('recommended') }}</template></span>
                </label>
              </fieldset>
              <div v-if="db.driver !== 'pgsql'" class="alert alert-soft alert-warning text-sm" role="alert">
                <TriangleAlert class="size-4 shrink-0" :stroke-width="1.5" />
                <div>
                  <p>{{ $t('These features need PostgreSQL and stay disabled:') }}</p>
                  <ul class="mt-1 list-disc ps-5">
                    <li v-for="f in database.pgsql_only" :key="f">{{ $t(`setup.pg.${f}`) }}</li>
                  </ul>
                </div>
              </div>
              <div class="grid gap-3 sm:grid-cols-2">
                <template v-if="db.driver !== 'sqlite'">
                  <FormField id="db-host" :label="$t('Host')" :error="dbErrors.host"><input id="db-host" v-model="db.host" class="input w-full font-mono" /></FormField>
                  <FormField id="db-port" :label="$t('Port')" :error="dbErrors.port"><input id="db-port" v-model.number="db.port" type="number" min="1" max="65535" class="input w-32 font-mono" /></FormField>
                </template>
                <FormField id="db-name" :label="db.driver === 'sqlite' ? $t('Database file') : $t('Database name')" :error="dbErrors.database">
                  <input id="db-name" v-model="db.database" class="input w-full font-mono" />
                </FormField>
                <template v-if="db.driver !== 'sqlite'">
                  <FormField id="db-user" :label="$t('User')" :error="dbErrors.username"><input id="db-user" v-model="db.username" class="input w-full font-mono" autocomplete="off" /></FormField>
                  <FormField id="db-pass" :label="$t('Password')" :error="dbErrors.password"><input id="db-pass" v-model="db.password" type="password" class="input w-full" autocomplete="new-password" /></FormField>
                </template>
                <FormField v-if="db.driver === 'pgsql'" id="db-ssl" :label="$t('TLS')" :error="dbErrors.sslmode">
                  <select id="db-ssl" v-model="db.sslmode" class="select w-full">
                    <option v-for="m in ['disable', 'prefer', 'require', 'verify-ca', 'verify-full']" :key="m" :value="m">{{ m }}</option>
                  </select>
                </FormField>
              </div>
              <p v-if="dbErrors.driver" class="text-error text-sm" role="alert">{{ dbErrors.driver }}</p>
              <div class="flex flex-wrap gap-2">
                <button type="button" class="btn btn-soft btn-sm" :disabled="dbBusy !== null" @click="callDatabase('test')">
                  <Loader v-if="dbBusy === 'test'" class="size-4 animate-spin" :stroke-width="1.5" /><FlaskConical v-else class="size-4" :stroke-width="1.5" /> {{ $t('Test connection') }}
                </button>
                <button v-if="probe?.ok && probe.version_ok && !probe.current" type="button" class="btn btn-primary btn-sm" :disabled="dbBusy !== null" @click="callDatabase('save')">
                  {{ $t('Save connection') }}
                </button>
              </div>
              <div v-if="probe" class="alert alert-soft text-sm" :class="probe.ok && probe.version_ok ? 'alert-success' : 'alert-error'" role="status">
                <div v-if="probe.ok" class="grid gap-0.5">
                  <span>{{ $t('Connected. Version :version.', { version: probe.version ?? '?' }) }}</span>
                  <span v-if="!probe.version_ok">{{ $t('This version is not supported.') }}</span>
                  <span v-if="probe.pending_migrations !== null">{{ $t(':count pending migrations (applied by the installation).', { count: String(probe.pending_migrations) }) }}</span>
                  <span v-if="!probe.current">{{ $t('This is not the running connection: save it and restart the panel to continue.') }}</span>
                </div>
                <span v-else class="font-mono text-xs">{{ probe.error }}</span>
              </div>
              <div v-if="saved" class="text-sm">
                <p v-if="saved.env_written">{{ $t('Connection saved to .env.') }}</p>
                <template v-else>
                  <p>{{ $t('The .env file is read-only. Set these variables and restart:') }}</p>
                  <pre class="bg-base-200 mt-1 overflow-x-auto rounded-lg p-2 font-mono text-xs">{{ saved.env_lines.join('\n') }}</pre>
                </template>
                <p v-if="saved.restart_required" class="text-warning mt-1">{{ $t('Restart the panel with the new connection, then open the setup again.') }}</p>
              </div>
            </template>

            <!-- 4. Instance -->
            <template v-else-if="current === 'instance'">
              <div class="grid gap-3 sm:grid-cols-2">
                <FormField id="i-name" :label="$t('Organization name')" :error="err('instance.organization_name')">
                  <input id="i-name" v-model="instance.organization_name" class="input w-full" maxlength="120" required />
                </FormField>
                <FormField id="i-url" :label="$t('Public URL')" :error="err('instance.public_url')">
                  <input id="i-url" v-model="instance.public_url" type="url" class="input w-full font-mono" required />
                </FormField>
                <FormField id="i-env" :label="$t('Environment')" :error="err('instance.environment')">
                  <select id="i-env" v-model="instance.environment" class="select w-full">
                    <option v-for="e in ['production', 'staging', 'development']" :key="e" :value="e">{{ $t(`setting.environment.${e}`) }}</option>
                  </select>
                </FormField>
                <FormField id="i-theme" :label="$t('Default theme')" :error="err('instance.default_theme')">
                  <select id="i-theme" v-model="instance.default_theme" class="select w-full">
                    <option v-for="t in ['light', 'dark', 'system']" :key="t" :value="t">{{ $t(`setting.default_theme.${t}`) }}</option>
                  </select>
                </FormField>
              </div>
              <label class="flex items-center gap-2 text-sm"><input v-model="instance.force_https" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('setting.force_https') }}</label>
              <label v-if="defaults.check_updates_available" class="flex items-start gap-2 text-sm">
                <input v-model="instance.check_updates" type="checkbox" class="switch switch-primary switch-sm mt-0.5" />
                <span>{{ $t('Check for updates') }}<span class="text-base-content/60 block text-xs">{{ $t('setting.check_updates.help') }}</span></span>
              </label>

              <div class="border-base-300 rounded-lg border p-3">
                <label class="flex items-center gap-2 text-sm"><input v-model="mailEnabled" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Configure e-mail now') }}</label>
                <div v-if="mailEnabled" class="mt-3 grid gap-3 sm:grid-cols-2">
                  <FormField id="m-mailer" :label="$t('Mailer')" :error="err('mail.mailer')">
                    <select id="m-mailer" v-model="mail.mailer" class="select w-full"><option v-for="m in ['smtp', 'sendmail', 'log']" :key="m" :value="m">{{ m }}</option></select>
                  </FormField>
                  <FormField id="m-from" :label="$t('Sender address')" :error="err('mail.from_address')"><input id="m-from" v-model="mail.from_address" type="email" class="input w-full" /></FormField>
                  <template v-if="mail.mailer === 'smtp'">
                    <FormField id="m-host" :label="$t('SMTP host')" :error="err('mail.host')"><input id="m-host" v-model="mail.host" class="input w-full font-mono" /></FormField>
                    <FormField id="m-port" :label="$t('Port')" :error="err('mail.port')"><input id="m-port" v-model.number="mail.port" type="number" class="input w-32 font-mono" /></FormField>
                    <FormField id="m-user" :label="$t('User')" :error="err('mail.username')"><input id="m-user" v-model="mail.username" class="input w-full" autocomplete="off" /></FormField>
                    <FormField id="m-pass" :label="$t('Password')" :error="err('mail.password')"><input id="m-pass" v-model="mail.password" type="password" class="input w-full" autocomplete="new-password" /></FormField>
                    <FormField id="m-scheme" :label="$t('Encryption')" :error="err('mail.scheme')">
                      <select id="m-scheme" v-model="mail.scheme" class="select w-full"><option value="smtp">STARTTLS</option><option value="smtps">SMTPS (TLS)</option></select>
                    </FormField>
                  </template>
                  <FormField id="m-name" :label="$t('Sender name')" :error="err('mail.from_name')"><input id="m-name" v-model="mail.from_name" class="input w-full" maxlength="100" /></FormField>
                  <div class="flex items-end gap-2 sm:col-span-2">
                    <FormField id="m-to" :label="$t('Send a test to')"><input id="m-to" v-model="mailTo" type="email" class="input w-full" /></FormField>
                    <button type="button" class="btn btn-soft btn-sm mb-0.5" :disabled="mailBusy || !mailTo" @click="testMail">
                      <Loader v-if="mailBusy" class="size-4 animate-spin" :stroke-width="1.5" /><Send v-else class="size-4" :stroke-width="1.5" /> {{ $t('Send test') }}
                    </button>
                  </div>
                  <p v-if="mailTest" class="text-sm sm:col-span-2" :class="mailTest.ok ? 'text-success' : 'text-error'" role="status">
                    {{ mailTest.ok ? $t('Test e-mail sent.') : mailTest.error }}
                  </p>
                </div>
              </div>

              <div class="border-base-300 rounded-lg border p-3">
                <label class="flex items-center gap-2 text-sm">
                  <input v-model="instance.telemetry_enabled" type="checkbox" class="switch switch-primary switch-sm" :disabled="!telemetry.available" />
                  {{ $t('Send anonymous usage statistics') }}
                </label>
                <p v-if="!telemetry.available" class="text-base-content/60 mt-1 text-xs">{{ $t('No telemetry address is configured on this server: nothing is sent.') }}</p>
                <template v-else>
                  <p class="text-base-content/60 mt-1 text-xs">{{ $t('Exactly this is sent (no names, hosts, IPs or zone data):') }}</p>
                  <pre class="bg-base-200 mt-1 overflow-x-auto rounded-lg p-2 font-mono text-xs">{{ JSON.stringify(telemetry.payload, null, 2) }}</pre>
                </template>
              </div>
            </template>

            <!-- 5. Administrator -->
            <template v-else-if="current === 'admin'">
              <div class="grid gap-3 sm:grid-cols-2">
                <FormField id="a-name" :label="$t('Name')" :error="err('admin.name')"><input id="a-name" v-model="admin.name" class="input w-full" autocomplete="name" required /></FormField>
                <FormField id="a-email" :label="$t('E-mail')" :error="err('admin.email')"><input id="a-email" v-model="admin.email" type="email" class="input w-full" autocomplete="username" required /></FormField>
                <FormField id="a-pass" :label="$t('Password')" :error="err('admin.password')">
                  <input id="a-pass" v-model="admin.password" type="password" class="input w-full" autocomplete="new-password" :minlength="passwordPolicy.min_length" aria-describedby="a-pass-meter" required />
                  <div id="a-pass-meter" class="mt-1">
                    <div class="flex gap-1" aria-hidden="true">
                      <span v-for="n in 4" :key="n" class="h-1 flex-1 rounded-full" :class="n <= strength ? (strength === 1 ? 'bg-error' : strength === 2 ? 'bg-warning' : 'bg-success') : 'bg-base-300'" />
                    </div>
                    <p class="text-base-content/60 mt-1 text-xs">
                      {{ $t('At least :min characters.', { min: String(passwordPolicy.min_length) }) }}
                      <template v-if="passwordPolicy.uncompromised"> {{ $t('Leaked passwords are refused.') }}</template>
                    </p>
                  </div>
                </FormField>
                <FormField id="a-pass2" :label="$t('Confirm password')">
                  <input id="a-pass2" v-model="admin.password_confirmation" type="password" class="input w-full" autocomplete="new-password" required />
                  <p v-if="admin.password_confirmation && admin.password !== admin.password_confirmation" class="text-error mt-1 text-xs">{{ $t('The passwords do not match.') }}</p>
                </FormField>
              </div>
              <label class="flex items-start gap-2 text-sm">
                <input v-model="admin.require_two_factor" type="checkbox" class="switch switch-primary switch-sm mt-0.5" />
                <span>{{ $t('Require two-factor authentication') }}<span class="text-base-content/60 block text-xs">{{ $t('Set up the authenticator app now; security keys are added later in the profile.') }}</span></span>
              </label>
              <div class="border-base-300 rounded-lg border p-3">
                <p class="text-sm font-medium">{{ $t('Authenticator app') }}</p>
                <p v-if="twoFactorConfirmed" class="text-success mt-1 flex items-center gap-1 text-sm" role="status"><CircleCheck class="size-4" :stroke-width="1.5" /> {{ $t('Two-factor authentication confirmed.') }}</p>
                <button v-if="!twoFactor" type="button" class="btn btn-soft btn-sm mt-2" :disabled="twoFactorBusy || !/^\S+@\S+\.\S+$/.test(admin.email)" @click="startTwoFactor">
                  <Loader v-if="twoFactorBusy" class="size-4 animate-spin" :stroke-width="1.5" /> {{ $t('Set up two-factor authentication') }}
                </button>
                <div v-else class="mt-2 grid gap-3 sm:grid-cols-[auto_1fr]">
                  <div class="size-44 rounded-lg bg-white p-2 [&>svg]:size-full" :aria-label="$t('QR code')" role="img" v-html="twoFactor.svg" />
                  <div class="grid min-w-0 content-start gap-2 text-sm">
                    <p class="text-base-content/70">{{ $t('Scan the QR code with the authenticator app or type the key:') }}</p>
                    <code class="bg-base-200 rounded-lg p-2 font-mono text-xs break-all">{{ twoFactor.secret }}</code>
                    <p class="text-base-content/70">{{ $t('Recovery codes: keep them somewhere safe, each works once.') }}</p>
                    <pre class="bg-base-200 rounded-lg p-2 font-mono text-xs">{{ recoveryText }}</pre>
                    <div class="flex flex-wrap gap-2">
                      <button type="button" class="btn btn-soft btn-xs" @click="copyRecovery"><Copy class="size-3.5" :stroke-width="1.5" /> {{ $t('Copy') }}</button>
                      <a :href="recoveryHref" download="magicdns-recovery-codes.txt" class="btn btn-soft btn-xs"><Download class="size-3.5" :stroke-width="1.5" /> {{ $t('Download') }}</a>
                    </div>
                    <div v-if="!twoFactorConfirmed" class="flex items-end gap-2">
                      <FormField id="a-2fa-code" :label="$t('Code')" :error="twoFactorError ?? err('admin.two_factor')">
                        <input id="a-2fa-code" v-model="twoFactorCode" class="input w-32 font-mono" inputmode="numeric" autocomplete="one-time-code" maxlength="16" />
                      </FormField>
                      <button type="button" class="btn btn-primary btn-sm mb-0.5" :disabled="twoFactorBusy || twoFactorCode.length < 6" @click="confirmTwoFactor">{{ $t('Confirm') }}</button>
                    </div>
                  </div>
                </div>
                <p v-if="!twoFactor && (twoFactorError || err('admin.two_factor'))" class="text-error mt-1 text-xs" role="alert">{{ twoFactorError ?? err('admin.two_factor') }}</p>
              </div>
              <label class="flex items-start gap-2 text-sm">
                <input v-model="admin.emergency_access" type="checkbox" class="switch switch-primary switch-sm mt-0.5" />
                <span>{{ $t('Emergency account') }}<span class="text-base-content/60 block text-xs">{{ $t('Can still sign in with a password when SSO is required.') }}</span></span>
              </label>
            </template>

            <!-- 6. DNS server -->
            <template v-else-if="current === 'server'">
              <fieldset class="grid gap-2 sm:grid-cols-3">
                <legend class="mb-1 text-sm">{{ $t('First DNS server') }}</legend>
                <label v-for="k in ['node', 'driver', 'later']" :key="k" class="border-base-300 has-[:checked]:border-primary has-[:checked]:bg-primary/5 rounded-lg border p-3">
                  <input v-model="server.kind" type="radio" name="server-kind" class="radio radio-sm radio-primary" :value="k" />
                  <span class="mt-1 block text-sm font-medium">{{ $t(`setup.server.${k}`) }}</span>
                  <span class="text-base-content/60 block text-xs">{{ $t(`setup.server.${k}.help`) }}</span>
                </label>
              </fieldset>
              <div v-if="server.kind === 'driver'" class="border-base-300 grid gap-3 rounded-lg border p-3 sm:grid-cols-2">
                <p v-if="!dnsDrivers.length" class="text-base-content/60 text-sm sm:col-span-2">{{ $t('No external driver is available on this installation.') }}</p>
                <template v-else>
                  <FormField id="dr-type" :label="$t('Driver')" :error="driverErrors.driver_type">
                    <select id="dr-type" v-model="driver.driver_type" class="select w-full" @change="selectDnsDriver">
                      <option v-for="d in dnsDrivers" :key="d.key" :value="d.key">{{ $t(`driver.${d.key}`) }}</option>
                    </select>
                  </FormField>
                  <FormField id="dr-name" :label="$t('Name')" :error="driverErrors.name"><input id="dr-name" v-model="driver.name" class="input w-full font-mono" maxlength="100" /></FormField>
                  <FormField id="dr-mode" :label="$t('Sync mode')" :error="driverErrors.sync_mode">
                    <select id="dr-mode" v-model="driver.sync_mode" class="select w-full">
                      <option v-for="m in syncModes" :key="m" :value="m">{{ $t(`sync_mode.${m}`) }}</option>
                    </select>
                  </FormField>
                  <CredentialFields v-model="driver.credentials" :fields="driverFields" id-prefix="dr" :error-for="driverError" />
                  <div class="flex flex-wrap items-center gap-2 sm:col-span-2">
                    <button type="button" class="btn btn-soft btn-sm" :disabled="driverBusy || !driver.name" @click="testDriver">
                      <Loader v-if="driverBusy" class="size-4 animate-spin" :stroke-width="1.5" /><FlaskConical v-else class="size-4" :stroke-width="1.5" /> {{ $t('Test connection') }}
                    </button>
                  </div>
                  <div v-if="driverTest" class="alert alert-soft text-sm sm:col-span-2" :class="driverTest.ok ? 'alert-success' : 'alert-error'" role="status">
                    <div class="grid min-w-0 gap-1">
                      <span>{{ driverTest.ok ? $t('Connected. Version :version.', { version: driverTest.version ?? '?' }) : driverTest.message }}</span>
                      <template v-if="driverTest.ok && driverTest.zones">
                        <label class="flex items-center gap-2"><input v-model="server.import" type="checkbox" class="checkbox checkbox-sm" /> {{ $t('Import the :count zones it serves', { count: String(driverTest.zones.length) }) }}</label>
                        <ul v-if="driverTest.zones.length" class="max-h-40 overflow-y-auto font-mono text-xs">
                          <li v-for="z in driverTest.zones" :key="z.name">{{ z.name }} · {{ z.records }}<template v-if="z.exists"> · {{ $t('already exists') }}</template></li>
                        </ul>
                      </template>
                    </div>
                  </div>
                </template>
              </div>
              <div class="grid gap-3 sm:grid-cols-2">
                <FormField id="d-ttl" :label="$t('Default TTL for new records (seconds)')" :error="err('dns.default_ttl')">
                  <input id="d-ttl" v-model.number="server.default_ttl" type="number" min="0" class="input w-40 font-mono" />
                </FormField>
                <FormField id="d-soa" :label="$t('SOA contact')" :error="err('dns.soa_contact')">
                  <input id="d-soa" v-model="server.soa_contact" type="email" class="input w-full font-mono" placeholder="hostmaster@example.com" />
                </FormField>
                <FormField id="d-ns" :label="$t('Default name servers')" :error="err('dns.ns') ?? Object.entries(runErrors).find(([k]) => k.startsWith('dns.ns.'))?.[1]" class="sm:col-span-2">
                  <textarea id="d-ns" v-model="server.ns" rows="2" class="textarea w-full font-mono text-sm" placeholder="ns1.example.com." spellcheck="false" />
                </FormField>
              </div>
            </template>

            <!-- Restore (mode "restore", after the database step) -->
            <template v-else-if="current === 'restore'">
              <p class="text-base-content/70 text-sm">{{ $t('Choose a MagicDNS backup (.zip). It must come from the same database type and the same APP_KEY; users, zones and settings come from it.') }}</p>
              <FormField id="r-file" :label="$t('Backup file')" :error="err('file')">
                <input id="r-file" type="file" accept=".zip,application/zip" class="input w-full" @change="pickArchive" />
              </FormField>
              <FormField id="r-pass" :label="$t('Archive password')" :error="err('password')">
                <input id="r-pass" v-model="archivePassword" type="password" class="input w-full" autocomplete="off" />
              </FormField>
              <label class="flex items-start gap-2 text-sm">
                <input v-model="restoreConfirmed" type="checkbox" class="checkbox checkbox-sm mt-0.5" />
                <span>{{ $t('I understand that everything in this database is replaced by the backup.') }}</span>
              </label>
              <p v-if="err('confirm')" class="text-error text-xs">{{ err('confirm') }}</p>
              <p v-if="runErrors.general || err('requirements')" class="text-error text-sm" role="alert">{{ runErrors.general ?? err('requirements') }}</p>
              <p v-if="running" class="flex items-center gap-2 text-sm" role="status"><Loader class="size-4 animate-spin" :stroke-width="1.5" /> {{ $t('Restoring: migrations, then the backup data…') }}</p>
            </template>

            <!-- 7. Review -->
            <template v-else>
              <dl class="divide-base-300 border-base-300 divide-y rounded-lg border text-sm">
                <div v-for="[s, value] in summary" :key="s" class="flex items-center gap-3 p-3">
                  <dt class="text-base-content/60 w-32 shrink-0">{{ $t(`setup.step.${s}`) }}</dt>
                  <dd class="min-w-0 flex-1 truncate">{{ value }}</dd>
                  <button type="button" class="btn btn-text btn-xs" @click="go(steps.indexOf(s))">{{ $t('Edit') }}</button>
                </div>
              </dl>
              <p v-if="runErrors.general" class="text-error text-sm" role="alert">{{ runErrors.general }}</p>
              <p v-if="running" class="flex items-center gap-2 text-sm" role="status"><Loader class="size-4 animate-spin" :stroke-width="1.5" /> {{ $t('Installing: migrations, settings, roles and the administrator…') }}</p>
            </template>

            <div class="border-base-300 mt-2 flex items-center gap-2 border-t pt-4">
              <button v-if="step > 0" type="button" class="btn btn-text btn-sm" :disabled="running" @click="step--">{{ $t('Back') }}</button>
              <span class="flex-1" />
              <span v-if="!stepReady(current, state) && current !== 'review'" class="text-base-content/60 text-xs">{{ $t('Complete this step to continue.') }}</span>
              <button v-if="current === 'restore'" type="button" class="btn btn-error btn-sm" :disabled="running || !stepReady('restore', state)" @click="restore">{{ $t('Restore') }}</button>
              <button v-else-if="current !== 'review'" type="button" class="btn btn-primary btn-sm" :disabled="!stepReady(current, state)" @click="step++">{{ $t('Next') }}</button>
              <button v-else type="button" class="btn btn-primary btn-sm" :disabled="running || reachable < steps.length - 1" @click="install">{{ $t('Install') }}</button>
            </div>
          </div>
        </section>
      </div>
    </div>
  </main>
</template>
