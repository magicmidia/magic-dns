<script setup lang="ts">
import { Head, Link, router, useForm } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { Activity, AlertTriangle, ArrowLeft, ArrowRight, CircleCheck, CircleX, Download, Pencil, Plug, Plus, Server } from 'lucide-vue-next';
import { computed, onMounted, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import PageTabs from '@/Components/PageTabs.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import CapabilityMatrix from '../Components/CapabilityMatrix.vue';
import CredentialFields from '../Components/CredentialFields.vue';
import NodeProfileFields from '../Components/NodeProfileFields.vue';
import NodeRegistration from '../Components/NodeRegistration.vue';
import NodeServiceFields from '../Components/NodeServiceFields.vue';
import {
    canLink, canLinkAny, hasRole, isAuthoritative, isSecretField, profileData, profilePayload, syncModes,
    type Capabilities, type DriverEntry, type DriverTest, type FilterSync, type LinkableZone, type ServerRole,
} from '../driverTypes';

/** Every server (M-SRV list), magic-dnsd included; driver actions only apply to `external` ones. */
interface ExternalNode {
    id: string;
    name: string;
    label: string | null;
    ipv4: string | null;
    external: boolean;
    qps: number | null;
    latency_p50_us: number | null;
    /** Tabs it shows under: declared roles, else derived from capabilities (Node::roleFilters). */
    role_filters: ServerRole[];
    cluster: string | null;
    driver_type: string;
    sync_mode: string;
    endpoint: string | null;
    status: string;
    version: string | null;
    last_heartbeat_at: string | null;
    zones_count: number;
    capabilities: Capabilities;
    manageable: boolean;
    cluster_id: string | null;
    /** C13b: current non-secret credential values (secret fields are never sent; empty without nodes.manage). */
    credentials: Record<string, string | number | boolean | null>;
    /** C13: last filter bundle sync of the engine. */
    filter_sync: FilterSync | null;
}

const props = defineProps<{
    drivers: DriverEntry[];
    nodes: ExternalNode[];
    clusters: { id: string; name: string }[];
    zones: LinkableZone[];
    /** TSIG key names for the Transferência step. */
    tsigKeys: string[];
    /** magic-dnsd nodes offered for the `rpz_source_node` credential (C8); any IP[:port] is still accepted. */
    rpz_source_nodes: { id: string; name: string; address: string }[];
    can: { manage: boolean; importZones: boolean; registerUnassigned: boolean };
}>();

const statusBadge: Record<string, string> = { online: 'badge-success', degraded: 'badge-warning', offline: 'badge-error', isolated: 'badge-neutral' };
const enabledCaps = (caps: Capabilities | null) => Object.entries(caps ?? {}).filter(([, on]) => on).map(([key]) => key);

// --- Add-server form (M-SRV, docs/16 C32; replaces the 3-step wizard of docs/04 Tela 4). magic-dnsd goes from
// "Software" to the token registration (D7, same panel as Topology). External nodes are created on "Connection" (needed
// to test them); identification and monitoring are saved on the last step through PUT /nodes/{id}/profile.
type StepKey = 'software' | 'register' | 'identity' | 'role' | 'connection' | 'zones' | 'protocols' | 'monitoring';
const dialog = ref<HTMLDialogElement | null>(null);
const dialogOpen = ref(false);
const step = ref<StepKey>('software');
const selectable = computed(() => props.drivers.filter((d) => d.available));
const form = useForm({
    name: '',
    cluster_id: '',
    driver_type: '',
    sync_mode: 'managed' as (typeof syncModes)[number],
    endpoint: '',
    credentials: {} as Record<string, string | number | boolean>,
});
const profile = useForm(profileData());
const driver = computed(() => props.drivers.find((d) => d.key === form.driver_type) ?? null);
const credentialFields = computed(() => (driver.value?.fields ?? []).filter((f) => f.name !== 'endpoint'));
const endpointField = computed(() => driver.value?.fields.find((f) => f.name === 'endpoint') ?? null);

const created = ref<{ id: string; name: string } | null>(null);
const test = ref<DriverTest | null>(null);
const testing = ref(false);
const linked = ref<string[]>([]);
const linking = ref(false);

const caps = computed<Capabilities>(() => test.value?.capabilities ?? driver.value?.capabilities ?? {});
// Declared roles decide the 5th step: Transferência for authoritative servers, Resolução otherwise (both when mixed).
const authoritative = computed(() => isAuthoritative(profile.server_roles));
const resolving = computed(() => !authoritative.value || profile.server_roles.some((r) => r === 'recursive' || r === 'filter'));
const steps = computed(() => (driver.value?.native ? [
    { key: 'software', label: 'Software' },
    { key: 'register', label: 'Register node' },
] : [
    { key: 'software', label: 'Software' },
    { key: 'identity', label: 'Identification' },
    { key: 'role', label: 'Role & scope' },
    { key: 'connection', label: 'Connection' },
    { key: 'zones', label: authoritative.value ? 'Zone transfer' : 'Resolution' },
    { key: 'protocols', label: 'Protocols' },
    { key: 'monitoring', label: 'Monitoring' },
]) as { key: StepKey; label: string }[]);
const stepIndex = computed(() => steps.value.findIndex((s) => s.key === step.value));
const go = (offset: number) => (step.value = steps.value[stepIndex.value + offset].key);

const selectDriver = (key: string) => {
    form.driver_type = key;
    // Suggested roles: what the software can do (the operator narrows them on "Função e escopo").
    const driverCaps = props.drivers.find((d) => d.key === key)?.capabilities ?? {};
    profile.server_roles = [
        ...(hasRole(driverCaps, 'authoritative') ? ['authoritative_primary'] : []),
        ...(hasRole(driverCaps, 'recursive') ? ['recursive'] : []),
        ...(hasRole(driverCaps, 'filter') ? ['filter'] : []),
    ];
    form.credentials = Object.fromEntries((props.drivers.find((d) => d.key === key)?.fields ?? []).filter((f) => f.name !== 'endpoint').map((f) => [f.name, f.default ?? (f.type === 'checkbox' ? false : '')]));
};

const openWizard = (key: string) => {
    form.reset();
    form.clearErrors();
    profile.reset();
    profile.clearErrors();
    selectDriver(key);
    step.value = 'software';
    created.value = null;
    test.value = null;
    linked.value = [];
    dialogOpen.value = true;
    dialog.value?.showModal();
};

const fieldError = (name: string) => form.errors[(name === 'endpoint' ? 'endpoint' : `credentials.${name}`) as keyof typeof form.errors];
// Validation errors of an earlier step send the form back there.
const errorStep: Record<string, StepKey> = {
    driver_type: 'software', name: 'identity', cluster_id: 'identity', label: 'identity', location: 'identity', environment: 'identity', ipv4: 'identity',
    ipv6: 'identity', sync_mode: 'role', server_roles: 'role', 'service.transfer': 'zones', 'service.resolution': 'zones', 'service.protocols': 'protocols',
};
const stepOf = (key: string) => errorStep[key] ?? errorStep[key.split('.').slice(0, 2).join('.')] ?? errorStep[key.split('.')[0]];
const backToError = (errors: Record<string, string>) => {
    const target = steps.value.find((s) => Object.keys(errors).some((k) => stepOf(k) === s.key));
    if (target) step.value = target.key;
};

const runTest = (nodeId: string) => {
    testing.value = true;
    router.post(`/nodes/${nodeId}/driver/test`, {}, {
        preserveScroll: true,
        preserveState: true,
        onFlash: (flash) => (test.value = (flash.driverTest as DriverTest | undefined) ?? null),
        onFinish: () => (testing.value = false),
    });
};

const save = () =>
    form
        .transform((data) => ({ ...data, cluster_id: data.cluster_id || null, endpoint: data.endpoint || null }))
        .post('/drivers/nodes', {
            preserveScroll: true,
            preserveState: true,
            onError: backToError,
            onFlash: (flash) => {
                created.value = (flash.createdNode as { id: string; name: string } | undefined) ?? null;
                if (created.value) runTest(created.value.id);
            },
        });

const linkableZones = computed(() => props.zones.filter((z) => canLink(caps.value, z.type)));
const canLinkZones = computed(() => form.sync_mode === 'managed' && canLinkAny(caps.value) && props.zones.length > 0);
const linkZones = () => {
    if (!created.value) return;
    linking.value = true;
    router.put(`/nodes/${created.value.id}/zones`, { zones: linked.value }, { preserveScroll: true, preserveState: true, onFinish: () => (linking.value = false) });
};

const finish = () => {
    if (!created.value) return;
    const nodeId = created.value.id;
    profile.transform(profilePayload).put(`/nodes/${nodeId}/profile`, {
        preserveScroll: true,
        preserveState: true,
        onError: backToError,
        onSuccess: () => {
            dialog.value?.close();
            router.visit(`/nodes/${nodeId}`);
        },
    });
};

// --- Server list filters (M-SRV): by role, derived from capabilities.
const roleFilter = ref<'all' | ServerRole>('all');
const roleTabs = [
    { key: 'all', label: 'All' },
    { key: 'authoritative', label: 'Authoritative servers' },
    { key: 'recursive', label: 'Recursive servers' },
    { key: 'filter', label: 'Filters' },
];
const shownNodes = computed(() => (roleFilter.value === 'all' ? props.nodes : props.nodes.filter((n) => n.role_filters.includes(roleFilter.value as ServerRole))));
const formatUs = (us: number | null) => (us === null ? '—' : us < 1000 ? `${us} µs` : `${(us / 1000).toFixed(1)} ms`);

const rowTests = ref<Record<string, DriverTest>>({});
const testNode = (node: ExternalNode) =>
    router.post(`/nodes/${node.id}/driver/test`, {}, {
        preserveScroll: true,
        onFlash: (flash) => {
            const result = flash.driverTest as DriverTest | undefined;
            if (result) rowTests.value = { ...rowTests.value, [node.id]: result };
        },
    });
const modeLabel = (mode: string) => trans(`sync_mode.${mode}`);
const fieldSuggestions = computed(() => ({
    rpz_source_node: props.rpz_source_nodes.map((n) => ({ value: n.address, label: n.name })),
}));
const syncIssues = (node: ExternalNode) =>
    node.filter_sync ? [...(!node.filter_sync.ok && node.filter_sync.message ? [node.filter_sync.message] : []), ...node.filter_sync.warnings] : [];

// --- Edit an external node (D16, C13b): secret fields (password, textarea) blank = keep; the server tests the
// connection before saving and answers 422 on `endpoint` when it fails, unless "save anyway" (force) is chosen.
const editDialog = ref<HTMLDialogElement | null>(null);
const editing = ref<ExternalNode | null>(null);
const editForm = useForm({
    name: '',
    cluster_id: '',
    sync_mode: 'managed' as string,
    endpoint: '',
    credentials: {} as Record<string, string | number | boolean>,
    force: false,
});
const editDriver = computed(() => props.drivers.find((d) => d.key === editing.value?.driver_type) ?? null);
const editFields = computed(() => (editDriver.value?.fields ?? []).filter((f) => f.name !== 'endpoint'));
const editEndpoint = computed(() => editDriver.value?.fields.find((f) => f.name === 'endpoint') ?? null);
const editFailed = computed(() => 'endpoint' in editForm.errors);
const openEdit = (node: ExternalNode) => {
    editing.value = node;
    editForm.clearErrors();
    editForm.name = node.name;
    editForm.cluster_id = node.cluster_id ?? '';
    editForm.sync_mode = node.sync_mode;
    editForm.endpoint = node.endpoint ?? '';
    editForm.force = false;
    editForm.credentials = Object.fromEntries(
        (props.drivers.find((d) => d.key === node.driver_type)?.fields ?? [])
            .filter((f) => f.name !== 'endpoint')
            .map((f) => [f.name, isSecretField(f) ? '' : (node.credentials[f.name] ?? f.default ?? (f.type === 'checkbox' ? false : ''))]),
    );
    editDialog.value?.showModal();
};
const editError = (name: string) => editForm.errors[`credentials.${name}` as keyof typeof editForm.errors];
const saveEdit = (force = false) => {
    if (!editing.value) return;
    editForm.force = force;
    editForm
        .transform((d) => ({
            ...d,
            cluster_id: d.cluster_id || null,
            endpoint: d.endpoint || null,
            // Blank secret = keep the stored one: send only what was typed.
            credentials: Object.fromEntries(
                Object.entries(d.credentials).filter(([key, value]) => {
                    const field = editFields.value.find((f) => f.name === key);
                    return value !== '' || !field || !isSecretField(field);
                }),
            ),
        }))
        .put(`/drivers/nodes/${editing.value.id}`, { preserveScroll: true, onSuccess: () => editDialog.value?.close() });
};

// Deep link from the server detail page: ?edit=<id> opens the connection form.
onMounted(() => {
    const node = props.nodes.find((n) => n.id === new URLSearchParams(window.location.search).get('edit'));
    if (node && node.external && node.manageable && props.can.manage) openEdit(node);
});
</script>

<template>
  <Head :title="$t('Nodes & Drivers')" />
  <AppLayout :title="$t('Nodes & Drivers')">
    <p class="text-base-content/70 mb-4 max-w-3xl text-sm">
      {{ $t('Connect existing DNS servers: MagicDNS pushes zones and filters to managed nodes, imports zones from legacy servers or only monitors them.') }}
    </p>

    <div class="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
      <article v-for="entry in drivers" :key="entry.key" class="card border-base-300 flex flex-col border p-4" :class="{ 'opacity-70': !entry.available }">
        <div class="mb-2 flex items-start gap-3">
          <span class="bg-primary/10 text-primary inline-flex size-9 shrink-0 items-center justify-center rounded-lg">
            <Server v-if="entry.native" class="size-5" :stroke-width="1.5" />
            <Plug v-else class="size-5" :stroke-width="1.5" />
          </span>
          <div class="min-w-0">
            <h2 class="font-semibold">{{ $t(`driver.${entry.key}`) }}</h2>
            <p class="text-base-content/60 font-mono text-xs">{{ entry.key }}</p>
          </div>
          <span v-if="entry.native" class="badge badge-soft badge-primary badge-sm ml-auto">{{ $t('Native') }}</span>
          <span v-else-if="!entry.available" class="badge badge-soft badge-sm ml-auto whitespace-nowrap">{{ $t('Not available yet') }}</span>
        </div>
        <p class="text-base-content/70 mb-3 text-sm">{{ $t(`driver.${entry.key}.description`) }}</p>
        <div v-if="entry.capabilities" class="mb-4 flex flex-wrap gap-1">
          <span v-for="cap in enabledCaps(entry.capabilities)" :key="cap" class="badge badge-soft badge-sm">{{ $t(`capability.${cap}`) }}</span>
        </div>
        <div class="mt-auto">
          <button v-if="entry.native && can.manage" class="btn btn-soft btn-sm" @click="openWizard(entry.key)">
            <Plus class="size-4" :stroke-width="1.5" /> {{ $t('Register node') }}
          </button>
          <button v-else-if="entry.available && can.manage" class="btn btn-primary btn-sm" @click="openWizard(entry.key)">
            <Plug class="size-4" :stroke-width="1.5" /> {{ $t('Connect') }}
          </button>
        </div>
      </article>
    </div>

    <h2 class="mb-2 mt-8 text-sm font-semibold">{{ $t('DNS servers') }}</h2>
    <PageTabs v-model="roleFilter" :tabs="roleTabs" :label="$t('Filter servers by role')" />
    <div :id="`panel-${roleFilter}`" class="card border-base-300 overflow-x-auto border" role="tabpanel" :aria-labelledby="`tab-${roleFilter}`">
      <table class="table">
        <thead>
          <tr>
            <th>{{ $t('Server') }}</th>
            <th>{{ $t('Software') }}</th>
            <th>IPv4</th>
            <th>{{ $t('Status') }}</th>
            <th class="text-right">QPS</th>
            <th class="text-right">{{ $t('Latency') }}</th>
            <th class="text-right">{{ $t('Zones') }}</th>
            <th><span class="sr-only">{{ $t('Actions') }}</span></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="node in shownNodes" :key="node.id" class="hover">
            <td>
              <Link :href="`/nodes/${node.id}`" class="link link-hover font-medium">{{ node.label || node.name }}</Link>
              <p v-if="node.label" class="text-base-content/60 font-mono text-xs">{{ node.name }}</p>
            </td>
            <td>
              {{ $t(`driver.${node.driver_type}`) }} <span class="text-base-content/60 font-mono text-xs">{{ node.version ?? '' }}</span>
              <p v-if="node.external" class="text-base-content/60 text-xs">{{ modeLabel(node.sync_mode) }}</p>
            </td>
            <td class="font-mono text-sm">{{ node.ipv4 ?? '—' }}</td>
            <td>
              <span class="badge badge-soft badge-sm" :class="statusBadge[node.status]">{{ $t(`node.${node.status}`) }}</span>
              <details v-if="syncIssues(node).length" class="mt-1 text-xs">
                <summary class="text-warning flex cursor-pointer list-none items-center gap-1">
                  <AlertTriangle class="size-3.5" :stroke-width="1.5" /> {{ $t('Filter sync warnings') }} ({{ syncIssues(node).length }})
                </summary>
                <ul class="list-disc ps-5">
                  <li v-for="(w, i) in syncIssues(node)" :key="i" class="max-w-72 break-words">{{ w }}</li>
                </ul>
              </details>
            </td>
            <td class="text-right font-mono text-sm">{{ node.qps?.toLocaleString() ?? '—' }}</td>
            <td class="text-right font-mono text-sm">{{ formatUs(node.latency_p50_us) }}</td>
            <td class="text-right font-mono text-sm">{{ node.zones_count }}</td>
            <td class="whitespace-nowrap text-right">
              <template v-if="node.manageable">
                <button class="btn btn-text btn-sm" @click="testNode(node)">
                  <Activity class="size-4" :stroke-width="1.5" /> {{ $t('Test driver') }}
                </button>
                <button v-if="can.manage && node.external" class="btn btn-text btn-sm" @click="openEdit(node)">
                  <Pencil class="size-4" :stroke-width="1.5" /> {{ $t('Edit') }}
                </button>
                <Link v-if="node.capabilities.import_zones && can.importZones" :href="`/nodes/${node.id}/import`" class="btn btn-text btn-sm">
                  <Download class="size-4" :stroke-width="1.5" /> {{ $t('Import zones') }}
                </Link>
              </template>
              <p v-if="rowTests[node.id]" class="text-xs" :class="rowTests[node.id].ok ? 'text-success' : 'text-error'" role="status">
                {{ rowTests[node.id].message }}<span v-if="rowTests[node.id].latency_ms !== null" class="font-mono"> · {{ rowTests[node.id].latency_ms }} ms</span>
              </p>
            </td>
          </tr>
          <tr v-if="!shownNodes.length">
            <td colspan="8" class="text-base-content/60 py-8 text-center">{{ nodes.length ? $t('No server with this role.') : $t('No DNS servers yet.') }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-2xl rounded-[13px] p-0 backdrop:bg-black/40" :aria-label="$t('Add a DNS server')" @close="dialogOpen = false">
      <div class="max-h-[90vh] overflow-y-auto p-5">
        <h2 class="mb-3 text-lg font-semibold">{{ $t('Add a DNS server') }}</h2>
        <ol class="mb-4 flex flex-wrap gap-1 text-xs" :aria-label="$t('Steps')">
          <li
            v-for="(s, n) in steps"
            :key="s.key"
            class="rounded-full px-2 py-0.5"
            :class="s.key === step ? 'bg-primary text-primary-content' : n < stepIndex ? 'bg-primary/10 text-primary' : 'bg-base-200 text-base-content/60'"
            :aria-current="s.key === step ? 'step' : undefined"
          >
            {{ n + 1 }}. {{ $t(s.label) }}
          </li>
        </ol>

        <form v-if="step === 'software'" class="space-y-4" @submit.prevent="go(1)">
          <FormField id="wizard-driver" :label="$t('Software')" :error="form.errors.driver_type">
            <select id="wizard-driver" :value="form.driver_type" class="select w-full" :disabled="!!created" @change="selectDriver(($event.target as HTMLSelectElement).value)">
              <option v-for="entry in selectable" :key="entry.key" :value="entry.key">{{ $t(`driver.${entry.key}`) }}</option>
            </select>
            <p v-if="form.driver_type" class="text-base-content/60 mt-1 text-xs">{{ $t(`driver.${form.driver_type}.description`) }}</p>
          </FormField>
          <p v-if="driver?.native" class="text-base-content/60 text-sm">{{ $t('magic-dnsd nodes register themselves with a token.') }}</p>
          <div class="flex justify-end gap-2 pt-2">
            <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
            <button type="submit" class="btn btn-primary btn-sm" :disabled="!form.driver_type">{{ $t('Next') }} <ArrowRight class="size-4" :stroke-width="1.5" /></button>
          </div>
        </form>

        <NodeRegistration
          v-else-if="step === 'register'"
          embedded
          :nodes="nodes"
          :clusters="clusters"
          :can-register-unassigned="can.registerUnassigned"
          :active="dialogOpen"
          @close="dialog?.close()"
          @open="(id) => router.visit(`/nodes/${id}`)"
        >
          <template #back>
            <button type="button" class="btn btn-text btn-sm mr-auto" @click="go(-1)"><ArrowLeft class="size-4" :stroke-width="1.5" /> {{ $t('Back') }}</button>
          </template>
        </NodeRegistration>

        <form v-else-if="step === 'identity'" class="space-y-3" @submit.prevent="go(1)">
          <div class="grid gap-3 sm:grid-cols-2">
            <FormField id="wizard-name" :label="$t('Hostname (node name)')" :error="form.errors.name">
              <input id="wizard-name" v-model="form.name" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.name }" placeholder="pdns1.corp" required maxlength="100" :disabled="!!created" />
            </FormField>
            <FormField id="wizard-cluster" :label="$t('Cluster')" :error="form.errors.cluster_id">
              <select id="wizard-cluster" v-model="form.cluster_id" class="select w-full" :disabled="!!created">
                <option value="">{{ $t('No cluster') }}</option>
                <option v-for="cluster in clusters" :key="cluster.id" :value="cluster.id">{{ cluster.name }}</option>
              </select>
            </FormField>
          </div>
          <NodeProfileFields :form="profile" part="identity" id-prefix="wizard" />
          <div class="flex justify-between gap-2 pt-2">
            <button type="button" class="btn btn-text btn-sm" @click="go(-1)"><ArrowLeft class="size-4" :stroke-width="1.5" /> {{ $t('Back') }}</button>
            <button type="submit" class="btn btn-primary btn-sm">{{ $t('Next') }} <ArrowRight class="size-4" :stroke-width="1.5" /></button>
          </div>
        </form>

        <form v-else-if="step === 'role'" class="space-y-4" @submit.prevent="go(1)">
          <NodeServiceFields :form="profile" part="role" id-prefix="wizard" />
          <fieldset>
            <legend class="label-text mb-1 text-sm">{{ $t('Sync mode') }}</legend>
            <div class="grid gap-2 sm:grid-cols-3">
              <label v-for="mode in syncModes" :key="mode" class="border-base-300 has-[:checked]:border-primary has-[:checked]:bg-primary/5 flex cursor-pointer flex-col gap-1 rounded-lg border p-3">
                <span class="flex items-center gap-2 text-sm font-medium">
                  <input v-model="form.sync_mode" type="radio" class="radio radio-sm radio-primary" name="sync_mode" :value="mode" :disabled="!!created" />
                  {{ modeLabel(mode) }}
                </span>
                <span class="text-base-content/60 text-xs">{{ $t(`sync_mode.${mode}.help`) }}</span>
              </label>
            </div>
            <p v-if="form.errors.sync_mode" class="text-error mt-1 text-xs" role="alert">{{ form.errors.sync_mode }}</p>
          </fieldset>
          <div class="flex justify-between gap-2 pt-2">
            <button type="button" class="btn btn-text btn-sm" @click="go(-1)"><ArrowLeft class="size-4" :stroke-width="1.5" /> {{ $t('Back') }}</button>
            <button type="submit" class="btn btn-primary btn-sm">{{ $t('Next') }} <ArrowRight class="size-4" :stroke-width="1.5" /></button>
          </div>
        </form>

        <form v-else-if="step === 'connection' && !created" class="space-y-3" @submit.prevent="save">
          <FormField v-if="endpointField" id="wizard-endpoint" :label="$t(endpointField.label) + (endpointField.required ? ' *' : '')" :error="form.errors.endpoint">
            <input id="wizard-endpoint" v-model="form.endpoint" :type="endpointField.type === 'url' ? 'url' : 'text'" class="input w-full font-mono" :class="{ 'is-invalid': form.errors.endpoint }" :placeholder="endpointField.placeholder ?? ''" :required="endpointField.required" />
            <p v-if="endpointField.help" class="text-base-content/60 mt-1 text-xs">{{ $t(endpointField.help) }}</p>
          </FormField>
          <CredentialFields v-model="form.credentials" :fields="credentialFields" id-prefix="wizard" :error-for="fieldError" :suggestions="fieldSuggestions" />
          <div class="flex justify-between gap-2 pt-2">
            <button type="button" class="btn btn-text btn-sm" @click="go(-1)"><ArrowLeft class="size-4" :stroke-width="1.5" /> {{ $t('Back') }}</button>
            <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save and test') }}</button>
          </div>
        </form>

        <div v-else-if="step === 'connection'" class="space-y-4">
          <div v-if="testing" class="text-base-content/70 flex items-center gap-2 text-sm" role="status">
            <span class="loading loading-spinner loading-sm" /> {{ $t('Testing connection…') }}
          </div>
          <div v-else-if="test" class="alert alert-soft" :class="test.ok ? 'alert-success' : 'alert-error'" role="status">
            <CircleCheck v-if="test.ok" class="size-5" :stroke-width="1.5" />
            <CircleX v-else class="size-5" :stroke-width="1.5" />
            <div>
              <p class="font-medium">{{ test.ok ? $t('Connection OK') : $t('Connection failed') }}</p>
              <p class="text-sm">
                {{ test.message }}
                <span v-if="test.latency_ms !== null" class="font-mono">· {{ test.latency_ms }} ms</span>
              </p>
            </div>
            <button v-if="created" class="btn btn-text btn-sm ml-auto" @click="runTest(created.id)">{{ $t('Test again') }}</button>
          </div>
          <section>
            <h3 class="mb-2 text-sm font-semibold">{{ $t('Capabilities') }}</h3>
            <CapabilityMatrix :capabilities="caps" />
          </section>
          <div class="flex justify-end pt-2">
            <button type="button" class="btn btn-primary btn-sm" @click="go(1)">{{ $t('Next') }} <ArrowRight class="size-4" :stroke-width="1.5" /></button>
          </div>
        </div>

        <div v-else-if="step === 'zones'" class="space-y-4">
          <NodeServiceFields v-if="authoritative" :form="profile" part="transfer" id-prefix="wizard" :tsig-keys="tsigKeys" />
          <NodeServiceFields v-if="resolving" :form="profile" part="resolution" id-prefix="wizard" />
          <section v-if="canLinkZones">
            <h3 class="mb-1 text-sm font-semibold">{{ $t('Linked zones') }}</h3>
            <p class="text-base-content/60 mb-2 text-xs">{{ $t('MagicDNS pushes these zones to the server on every publish.') }}</p>
            <div class="border-base-300 max-h-48 overflow-y-auto rounded-lg border p-2">
              <label v-for="zone in linkableZones" :key="zone.id" class="hover:bg-base-200 flex items-center gap-2 rounded px-2 py-1 text-sm">
                <input v-model="linked" type="checkbox" class="checkbox checkbox-sm" :value="zone.id" />
                <span class="font-mono">{{ zone.name }}</span>
                <span class="text-base-content/50 text-xs">{{ zone.type }}</span>
              </label>
              <p v-if="!linkableZones.length" class="text-base-content/60 px-2 py-1 text-sm">{{ $t('No compatible zones.') }}</p>
            </div>
            <button class="btn btn-soft btn-sm mt-2" :disabled="linking || !created" @click="linkZones">{{ $t('Link zones') }}</button>
          </section>
          <p v-else class="text-base-content/60 text-sm">{{ $t('In this mode the panel does not push zones to this server.') }}</p>
          <div class="flex flex-wrap justify-between gap-2 pt-2">
            <button type="button" class="btn btn-text btn-sm" @click="go(-1)"><ArrowLeft class="size-4" :stroke-width="1.5" /> {{ $t('Back') }}</button>
            <div class="flex gap-2">
              <Link v-if="created && caps.import_zones && can.importZones" :href="`/nodes/${created.id}/import`" class="btn btn-soft btn-sm">
                <Download class="size-4" :stroke-width="1.5" /> {{ $t('Import zones') }}
              </Link>
              <button type="button" class="btn btn-primary btn-sm" @click="go(1)">{{ $t('Next') }} <ArrowRight class="size-4" :stroke-width="1.5" /></button>
            </div>
          </div>
        </div>

        <form v-else-if="step === 'protocols'" class="space-y-3" @submit.prevent="go(1)">
          <NodeServiceFields :form="profile" part="protocols" id-prefix="wizard" />
          <div class="flex justify-between gap-2 pt-2">
            <button type="button" class="btn btn-text btn-sm" @click="go(-1)"><ArrowLeft class="size-4" :stroke-width="1.5" /> {{ $t('Back') }}</button>
            <button type="submit" class="btn btn-primary btn-sm">{{ $t('Next') }} <ArrowRight class="size-4" :stroke-width="1.5" /></button>
          </div>
        </form>

        <form v-else class="space-y-3" @submit.prevent="finish">
          <NodeProfileFields :form="profile" part="monitoring" id-prefix="wizard" />
          <div class="flex justify-between gap-2 pt-2">
            <button type="button" class="btn btn-text btn-sm" @click="go(-1)"><ArrowLeft class="size-4" :stroke-width="1.5" /> {{ $t('Back') }}</button>
            <button type="submit" class="btn btn-primary btn-sm" :disabled="profile.processing || !created">{{ $t('Finish') }}</button>
          </div>
        </form>
      </div>
    </dialog>

    <dialog ref="editDialog" class="bg-base-100 text-base-content m-auto w-full max-w-xl rounded-[13px] p-0 backdrop:bg-black/40" :aria-label="$t('Edit node')">
      <form v-if="editing" class="max-h-[85vh] space-y-3 overflow-y-auto p-5" @submit.prevent="saveEdit(false)">
        <h2 class="text-lg font-semibold">{{ $t('Edit :name', { name: editing.name }) }}</h2>
        <p class="text-base-content/60 text-xs">{{ $t(`driver.${editing.driver_type}`) }} · {{ $t('Secret fields left blank keep their current value.') }}</p>
        <div class="grid gap-3 sm:grid-cols-2">
          <FormField id="edit-name" :label="$t('Node name')" :error="editForm.errors.name">
            <input id="edit-name" v-model="editForm.name" class="input w-full font-mono" required maxlength="100" />
          </FormField>
          <FormField id="edit-cluster" :label="$t('Cluster')" :error="editForm.errors.cluster_id">
            <select id="edit-cluster" v-model="editForm.cluster_id" class="select w-full">
              <option value="">{{ $t('No cluster') }}</option>
              <option v-for="cluster in clusters" :key="cluster.id" :value="cluster.id">{{ cluster.name }}</option>
            </select>
          </FormField>
        </div>
        <FormField id="edit-mode" :label="$t('Sync mode')" :error="editForm.errors.sync_mode">
          <select id="edit-mode" v-model="editForm.sync_mode" class="select w-full">
            <option v-for="mode in syncModes" :key="mode" :value="mode">{{ modeLabel(mode) }}</option>
          </select>
        </FormField>
        <FormField v-if="editEndpoint" id="edit-endpoint" :label="$t(editEndpoint.label)" :error="editForm.errors.endpoint">
          <input id="edit-endpoint" v-model="editForm.endpoint" :type="editEndpoint.type === 'url' ? 'url' : 'text'" class="input w-full font-mono" :placeholder="editEndpoint.placeholder ?? ''" />
          <p v-if="editEndpoint.help" class="text-base-content/60 mt-1 text-xs">{{ $t(editEndpoint.help) }}</p>
        </FormField>
        <CredentialFields v-model="editForm.credentials" :fields="editFields" id-prefix="edit" :error-for="editError" :suggestions="fieldSuggestions" keep-secrets />
        <div class="flex flex-wrap justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="editDialog?.close()">{{ $t('Cancel') }}</button>
          <button v-if="editFailed" type="button" class="btn btn-soft btn-warning btn-sm" :disabled="editForm.processing" @click="saveEdit(true)">{{ $t('Save anyway') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="editForm.processing">
            <span v-if="editForm.processing" class="loading loading-spinner loading-xs" /> {{ $t('Test and save') }}
          </button>
        </div>
      </form>
    </dialog>
  </AppLayout>

</template>
